//! Multi-host connection manager aggregating multiple `somad` connections.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use synapse::ids::HostId;
use synapse::somad::{BotDescriptor, HostDescriptor};

use crate::config::HostEndpoint;
use crate::connection::HostConnection;
use crate::error::ClientError;

/// Multi-host Synapse client SDK managing connections to one or more `somad` daemons.
#[derive(Clone, Default)]
pub struct SomaClient {
    inner: Arc<RwLock<BTreeMap<String, HostConnection>>>,
}

impl std::fmt::Debug for SomaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<String> = self
            .inner
            .read()
            .expect("client lock poisoned")
            .keys()
            .cloned()
            .collect();
        f.debug_struct("SomaClient")
            .field("endpoints", &keys)
            .finish()
    }
}

impl SomaClient {
    /// Creates an empty multi-host connection manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Connects to `endpoint` and registers it under `endpoint.key`.
    ///
    /// If an existing connection is registered under the same key, it is closed and replaced.
    pub async fn connect_host(
        &self,
        endpoint: HostEndpoint,
    ) -> Result<HostConnection, ClientError> {
        let key = endpoint.key.clone();
        let conn = HostConnection::connect(endpoint).await?;
        let previous = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, conn.clone());
        if let Some(old) = previous {
            old.close();
        }
        Ok(conn)
    }

    /// Returns the connection registered under `key`.
    pub fn connection_by_key(&self, key: &str) -> Result<HostConnection, ClientError> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .cloned()
            .ok_or_else(|| ClientError::UnknownEndpoint(key.to_owned()))
    }

    /// Returns the connection whose negotiated `ServerHello` reports `host_id`.
    pub fn connection(&self, host_id: HostId) -> Result<HostConnection, ClientError> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .find(|conn| conn.host_id() == Some(host_id))
            .cloned()
            .ok_or(ClientError::UnknownHost(host_id))
    }

    /// Lists all active managed connections in endpoint-key order.
    pub fn connections(&self) -> Vec<HostConnection> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// Disconnects and removes the connection registered under `key`.
    pub fn remove_host(&self, key: &str) -> Option<HostConnection> {
        let conn = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(key);
        if let Some(c) = &conn {
            c.close();
        }
        conn
    }

    /// Queries all connected hosts and aggregates their reported [`HostDescriptor`]s.
    pub async fn all_hosts(&self) -> Vec<(String, Result<Vec<HostDescriptor>, ClientError>)> {
        let conns = self.connections();
        let mut results = Vec::with_capacity(conns.len());
        for conn in conns {
            let key = conn.endpoint_key().to_owned();
            let res = conn.list_hosts().await;
            results.push((key, res));
        }
        results
    }

    /// Queries all connected hosts and aggregates their visible [`BotDescriptor`]s.
    pub async fn all_bots(&self) -> Vec<(String, Result<Vec<BotDescriptor>, ClientError>)> {
        let conns = self.connections();
        let mut results = Vec::with_capacity(conns.len());
        for conn in conns {
            let key = conn.endpoint_key().to_owned();
            let res = conn.list_bots().await;
            results.push((key, res));
        }
        results
    }

    /// Closes all managed host connections and clears the registry.
    pub fn shutdown(&self) {
        let conns = std::mem::take(
            &mut *self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (_, conn) in conns {
            conn.close();
        }
    }
}
