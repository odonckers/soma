//! Rust SDK client for `somad` over the Synapse wire protocol.
//!
//! Provides a multi-host connection manager supporting local Unix sockets and
//! authenticated TCP/TLS (certificate pinning, CA roots, and mutual HMAC pairing),
//! capability negotiation, keepalive heartbeats, exponential-backoff reconnect
//! with `CursorBinding`-validated resume, typed RPC methods for the full
//! `SomadRequest` surface, and live event-sourced projections.

pub mod api;
pub mod config;
pub mod connection;
pub mod error;
pub mod framing;
pub mod manager;
pub mod projections;
pub mod tls;

/// Canonical client identifier for `soma-client`.
pub const CLIENT_NAME: &str = "soma-client";

pub use api::{SetBotHarnessConfigParams, new_command_id};
pub use config::{
    ClientAuthConfig, DEFAULT_EVENT_BUFFER, DEFAULT_OUTBOX_CAPACITY, DEFAULT_REQUEST_TIMEOUT,
    HostEndpoint, ReconnectPolicy, TlsClientConfig, TransportConfig, default_somad_capabilities,
};
pub use connection::{ConnectionEvent, ConnectionState, HostConnection, SubscriptionHandle};
pub use error::ClientError;
pub use manager::SomaClient;
pub use projections::{
    ApprovalsProjection, AutomationProjection, DirectoryProjection, InboxProjection,
    IssueProjection, PeerHandoffsProjection, ProjectProjection, ProjectionState, ProjectionStep,
    RunLogProjection, ScopedDraftKey, ScopedDraftStore, SubscriptionProjection, ThreadProjection,
    WorkspaceProjection,
};
pub use synapse::somad::{
    BotHarnessConfigView, BotProviderOverride, HarnessKindWire, ProviderOverrideSummary,
};
pub use tls::sha256_bytes;

#[cfg(test)]
mod tests {
    use super::CLIENT_NAME;

    #[test]
    fn client_name_matches_crate() {
        assert_eq!(CLIENT_NAME, "soma-client");
    }
}
