//! Isolated `engram` child-process supervisor and Synapse `EngramDocGateway` bridge.
//!
//! Per `decision.somad_engram_isolation`, `somad` never links `crates/engram` directly.
//! Instead it speaks Synapse Wire v1 (`EngramClientFrame` / `EngramServerFrame`) over
//! Unix socket or TCP/TLS using `engram_client::CLIENT_NAME`.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use synapse::engram::{
    DocScopeQuery, EngramClientFrame, EngramRequest, EngramResponse, EngramServerFrame,
};
use synapse::envelopes::RequestEnvelope;
use synapse::error::ErrorCode;
use synapse::framing::{MAX_FRAME_BYTES, MAX_HELLO_BYTES};
use synapse::handshake::{Capability, ClientHello, ClientInfo, ServiceKind, WIRE_MAJOR};
use synapse::ids::{HostId, RequestId};
use synapse::somad::{EngramDocGatewayRequest, GatewayDocSummary, SomadResponse};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use uuid::Uuid;

use crate::authz::ScopeAssertion;
use crate::config::DeploymentMode;
use crate::transport::{pre_auth_decoder, write_async_frame};

/// Async trait abstracting the `engramd` gateway connection (real wire or offline mock).
pub trait EngramConnector: Send + Sync {
    fn gateway<'a>(
        &'a self,
        req: EngramDocGatewayRequest,
        assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>>;

    fn invalidate_policy_generation<'a>(
        &'a self,
        issuer: HostId,
        min_generation: u64,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

/// Offline connector used when `--no-engram` / `mode = "disabled"` is configured.
#[derive(Debug, Default)]
pub struct DisabledEngramConnector;

impl EngramConnector for DisabledEngramConnector {
    fn gateway<'a>(
        &'a self,
        _req: EngramDocGatewayRequest,
        _assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
        Box::pin(async { Err(ErrorCode::EngramUnavailable) })
    }

    fn invalidate_policy_generation<'a>(
        &'a self,
        _issuer: HostId,
        _min_generation: u64,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async { false })
    }
}

/// Prefix used on forward-compatible `Capability::Other` to carry a signed `ScopeAssertion`
/// inside Synapse `ClientHello` without altering `crates/synapse`.
pub const SCOPE_ASSERTION_CAP_PREFIX: &str = "scope_assertion:";

/// Prefix used on forward-compatible `Capability::Other` to request durable revocation invalidation.
pub const INVALIDATE_GEN_CAP_PREFIX: &str = "invalidate_policy_generation:";

/// Prefix required in `ServerHello.capabilities` to acknowledge durable revocation invalidation.
pub const INVALIDATE_ACK_CAP_PREFIX: &str = "policy_generation_acked:";

/// Synapse wire client connecting to a running `engramd` Unix socket or mTLS TCP endpoint.
#[derive(Clone)]
pub enum EngramEndpoint {
    Unix(PathBuf),
    Tcp {
        addr: String,
        tls_config: std::sync::Arc<rustls::ClientConfig>,
        server_name: String,
    },
}

/// Synapse wire client connecting to a running `engramd` Unix socket or mTLS TCP endpoint.
#[derive(Clone)]
pub struct WireEngramConnector {
    endpoint: EngramEndpoint,
    timeout: Duration,
}

impl WireEngramConnector {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            endpoint: EngramEndpoint::Unix(socket_path),
            timeout: Duration::from_secs(5),
        }
    }

    /// Creates a remote `engramd` connector enforcing TLS 1.3 mTLS (`docs/architecture/authorization.md` §1.6).
    pub fn new_tcp_mtls(
        addr: String,
        tls_config: std::sync::Arc<rustls::ClientConfig>,
        server_name: String,
    ) -> Self {
        Self {
            endpoint: EngramEndpoint::Tcp {
                addr,
                tls_config,
                server_name,
            },
            timeout: Duration::from_secs(5),
        }
    }

    async fn exchange_stream<S>(
        &self,
        mut stream: S,
        req: EngramRequest,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<EngramResponse, ErrorCode>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut requested_capabilities: BTreeSet<Capability> = [
            Capability::EngramDocGateway,
            Capability::EngramMountedDocs,
            Capability::EngramWorkspaceDocs,
        ]
        .into_iter()
        .collect();
        if let Some(a) = assertion
            && let Ok(encoded) = serde_json::to_string(a)
        {
            requested_capabilities.insert(Capability::Other(format!(
                "{SCOPE_ASSERTION_CAP_PREFIX}{encoded}"
            )));
        }

        let hello = EngramClientFrame::Hello(ClientHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Engramd,
            client: ClientInfo {
                name: engram_client::CLIENT_NAME.to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            requested_capabilities,
            auth: None,
        });
        write_async_frame(&mut stream, &hello, MAX_HELLO_BYTES)
            .await
            .map_err(|_| ErrorCode::EngramUnavailable)?;

        let mut decoder = pre_auth_decoder();
        let mut buf = [0u8; 4096];
        let server_hello = loop {
            if let Some(frame) = decoder
                .try_next::<EngramServerFrame>()
                .map_err(|_| ErrorCode::EngramUnavailable)?
            {
                break frame;
            }
            let n = tokio::time::timeout(self.timeout, stream.read(&mut buf))
                .await
                .map_err(|_| ErrorCode::EngramUnavailable)?
                .map_err(|_| ErrorCode::EngramUnavailable)?;
            if n == 0 {
                return Err(ErrorCode::EngramUnavailable);
            }
            decoder
                .push(&buf[..n])
                .map_err(|_| ErrorCode::EngramUnavailable)?;
        };
        match server_hello {
            EngramServerFrame::Hello(h) if h.service == ServiceKind::Engramd => {}
            _ => return Err(ErrorCode::WrongService),
        }
        decoder.set_max_len(MAX_FRAME_BYTES);

        let frame = EngramClientFrame::Request(RequestEnvelope {
            id: RequestId(1),
            body: req,
        });
        write_async_frame(&mut stream, &frame, MAX_FRAME_BYTES)
            .await
            .map_err(|_| ErrorCode::EngramUnavailable)?;

        let reply = loop {
            if let Some(frame) = decoder
                .try_next::<EngramServerFrame>()
                .map_err(|_| ErrorCode::EngramUnavailable)?
            {
                break frame;
            }
            let n = tokio::time::timeout(self.timeout, stream.read(&mut buf))
                .await
                .map_err(|_| ErrorCode::EngramUnavailable)?
                .map_err(|_| ErrorCode::EngramUnavailable)?;
            if n == 0 {
                return Err(ErrorCode::EngramUnavailable);
            }
            decoder
                .push(&buf[..n])
                .map_err(|_| ErrorCode::EngramUnavailable)?;
        };
        let _ = stream.shutdown().await;

        match reply {
            EngramServerFrame::Response(resp) => Ok(resp.body),
            EngramServerFrame::Error(err) => Err(err.code),
            _ => Err(ErrorCode::EngramUnavailable),
        }
    }

    async fn exchange(
        &self,
        req: EngramRequest,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<EngramResponse, ErrorCode> {
        match &self.endpoint {
            EngramEndpoint::Unix(path) => {
                let stream = tokio::time::timeout(self.timeout, UnixStream::connect(path))
                    .await
                    .map_err(|_| ErrorCode::EngramUnavailable)?
                    .map_err(|_| ErrorCode::EngramUnavailable)?;
                self.exchange_stream(stream, req, assertion).await
            }
            EngramEndpoint::Tcp {
                addr,
                tls_config,
                server_name,
            } => {
                let raw = tokio::time::timeout(self.timeout, tokio::net::TcpStream::connect(addr))
                    .await
                    .map_err(|_| ErrorCode::EngramUnavailable)?
                    .map_err(|_| ErrorCode::EngramUnavailable)?;
                let domain = rustls_pki_types::ServerName::try_from(server_name.clone())
                    .map_err(|_| ErrorCode::Malformed)?;
                let connector = tokio_rustls::TlsConnector::from(tls_config.clone());
                let tls_stream = tokio::time::timeout(self.timeout, connector.connect(domain, raw))
                    .await
                    .map_err(|_| ErrorCode::EngramUnavailable)?
                    .map_err(|_| ErrorCode::EngramUnavailable)?;
                self.exchange_stream(tls_stream, req, assertion).await
            }
        }
    }
}

impl EngramConnector for WireEngramConnector {
    fn gateway<'a>(
        &'a self,
        req: EngramDocGatewayRequest,
        assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
        Box::pin(async move {
            let engram_req = match req {
                EngramDocGatewayRequest::ListMounts => EngramRequest::MountList,
                EngramDocGatewayRequest::GetDoc {
                    doc_id,
                    workspace_id,
                } => EngramRequest::DocGet {
                    doc_id,
                    active_workspace: workspace_id,
                },
                EngramDocGatewayRequest::ListDocs {
                    workspace_id,
                    mount_id,
                    prefix,
                    ..
                } => {
                    let query = match (mount_id, workspace_id) {
                        (Some(mid), _) => DocScopeQuery::Mounted {
                            mount_id: mid,
                            prefix,
                        },
                        (None, Some(wid)) => DocScopeQuery::Workspace {
                            workspace_id: wid,
                            folder_id: None,
                        },
                        (None, None) => DocScopeQuery::AllAccessible { workspace_id: None },
                    };
                    EngramRequest::DocList { query }
                }
                EngramDocGatewayRequest::SearchDocs {
                    query,
                    workspace_id,
                    limit,
                } => EngramRequest::DocSearch {
                    scope: DocScopeQuery::AllAccessible { workspace_id },
                    query,
                    limit,
                },
            };
            let resp = self.exchange(engram_req, Some(&assertion)).await?;
            match resp {
                EngramResponse::Mounts { mounts } => Ok(SomadResponse::GatewayMounts {
                    mount_ids: mounts.into_iter().map(|m| m.mount_id).collect(),
                }),
                EngramResponse::Doc { doc } => Ok(SomadResponse::GatewayDocs {
                    docs: vec![GatewayDocSummary {
                        doc_id: doc.doc_id,
                        scope: doc.scope,
                        title: doc.title,
                        revision: doc.revision,
                        updated_at: doc.updated_at,
                    }],
                }),
                EngramResponse::DocSummaries { docs } => Ok(SomadResponse::GatewayDocs {
                    docs: docs
                        .into_iter()
                        .map(|d| GatewayDocSummary {
                            doc_id: d.doc_id,
                            scope: d.scope,
                            title: d.title,
                            revision: d.revision,
                            updated_at: d.updated_at,
                        })
                        .collect(),
                }),
                EngramResponse::DocSearchHits { hits } => Ok(SomadResponse::GatewayDocs {
                    docs: hits
                        .into_iter()
                        .map(|h| GatewayDocSummary {
                            doc_id: h.summary.doc_id,
                            scope: h.summary.scope,
                            title: h.summary.title,
                            revision: h.summary.revision,
                            updated_at: h.summary.updated_at,
                        })
                        .collect(),
                }),
                _ => Err(ErrorCode::Malformed),
            }
        })
    }

    fn invalidate_policy_generation<'a>(
        &'a self,
        issuer: HostId,
        min_generation: u64,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        // Request the invalidation capability and require Synapse's intersection echo of the exact
        // same `req_cap` in `ServerHello.capabilities` (never a plain MountList success).
        Box::pin(async move {
            let req_cap = Capability::Other(format!(
                "{INVALIDATE_GEN_CAP_PREFIX}{issuer}:{min_generation}"
            ));
            let hello = EngramClientFrame::Hello(ClientHello {
                wire_version: WIRE_MAJOR,
                protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
                service: ServiceKind::Engramd,
                client: ClientInfo {
                    name: engram_client::CLIENT_NAME.to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                },
                requested_capabilities: [req_cap.clone()].into_iter().collect(),
                auth: None,
            });
            match &self.endpoint {
                EngramEndpoint::Unix(path) => {
                    let Ok(Ok(mut stream)) =
                        tokio::time::timeout(self.timeout, UnixStream::connect(path)).await
                    else {
                        return false;
                    };
                    if write_async_frame(&mut stream, &hello, MAX_HELLO_BYTES)
                        .await
                        .is_err()
                    {
                        return false;
                    }
                    let mut decoder = pre_auth_decoder();
                    let mut buf = [0u8; 4096];
                    loop {
                        if let Ok(Some(EngramServerFrame::Hello(h))) =
                            decoder.try_next::<EngramServerFrame>()
                        {
                            return h.service == ServiceKind::Engramd
                                && h.capabilities.contains(&req_cap);
                        }
                        let Ok(Ok(n)) =
                            tokio::time::timeout(self.timeout, stream.read(&mut buf)).await
                        else {
                            return false;
                        };
                        if n == 0 || decoder.push(&buf[..n]).is_err() {
                            return false;
                        }
                    }
                }
                EngramEndpoint::Tcp {
                    addr,
                    tls_config,
                    server_name,
                } => {
                    let Ok(Ok(raw)) =
                        tokio::time::timeout(self.timeout, tokio::net::TcpStream::connect(addr))
                            .await
                    else {
                        return false;
                    };
                    let Ok(domain) = rustls_pki_types::ServerName::try_from(server_name.clone())
                    else {
                        return false;
                    };
                    let connector = tokio_rustls::TlsConnector::from(tls_config.clone());
                    let Ok(Ok(mut stream)) =
                        tokio::time::timeout(self.timeout, connector.connect(domain, raw)).await
                    else {
                        return false;
                    };
                    if write_async_frame(&mut stream, &hello, MAX_HELLO_BYTES)
                        .await
                        .is_err()
                    {
                        return false;
                    }
                    let mut decoder = pre_auth_decoder();
                    let mut buf = [0u8; 4096];
                    loop {
                        if let Ok(Some(EngramServerFrame::Hello(h))) =
                            decoder.try_next::<EngramServerFrame>()
                        {
                            return h.service == ServiceKind::Engramd
                                && h.capabilities.contains(&req_cap);
                        }
                        let Ok(Ok(n)) =
                            tokio::time::timeout(self.timeout, stream.read(&mut buf)).await
                        else {
                            return false;
                        };
                        if n == 0 || decoder.push(&buf[..n]).is_err() {
                            return false;
                        }
                    }
                }
            }
        })
    }
}

/// Generates a companion `<state_dir>/engram.toml` trusting the local `somad` host Ed25519 key.
pub fn generate_managed_engram_toml(
    mode: DeploymentMode,
    issuer_host_id: Uuid,
    issuer_name: &str,
    issuer_ed25519_pubkey_sha256: &str,
    socket_path: &Path,
) -> String {
    let mode_str = match mode {
        DeploymentMode::Personal => "personal",
        DeploymentMode::Standard => "standard",
        DeploymentMode::Organization => "organization",
    };
    let server_id = Uuid::new_v5(&issuer_host_id, b"managed-engram");
    format!(
        r#"schema_version = 1
mode = "{mode_str}"

[server]
id = "{server_id}"
name = "{issuer_name}-engram"
listen_unix = "{sock}"
listen_tcp = []

[trust.issuers.{issuer_name}]
host_id = "{issuer_host_id}"
ed25519_pubkey_sha256 = "{issuer_ed25519_pubkey_sha256}"
max_assertion_ttl_secs = 60
"#,
        sock = socket_path.display(),
    )
}

/// Supervised `engram` child process handle (`kill_on_drop(true)`).
pub struct ManagedEngramSupervisor {
    _child: Child,
}

impl ManagedEngramSupervisor {
    pub fn spawn(bin_path: &Path, config_path: &Path) -> std::io::Result<Self> {
        let child = Command::new(bin_path)
            .args(["serve", "--config"])
            .arg(config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        Ok(Self { _child: child })
    }
}
