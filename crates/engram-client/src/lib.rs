//! Rust SDK client for `engramd` over the Synapse wire protocol.

pub mod api;
pub mod config;
pub mod connection;
pub mod degraded;
pub mod framing;
pub mod managed;
pub mod tls;

pub use api::{HealthStatus, new_command_id};
pub use config::{ClientConfig, DeadlineConfig, EngramEndpoint, TlsClientConfig};
pub use connection::{ClientError, EngramClient, SubscriptionItem};
pub use degraded::{PrimeOutcome, doc_gateway_call, prime_or_degrade, remember_or_degrade};
pub use managed::ManagedEngram;

/// Canonical client identifier for `engram-client`.
pub const CLIENT_NAME: &str = "engram-client";

#[cfg(test)]
mod tests {
    use super::CLIENT_NAME;

    #[test]
    fn client_name_matches_crate() {
        assert_eq!(CLIENT_NAME, "engram-client");
    }
}
