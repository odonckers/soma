//! Rust client SDK for `engramd` over the Synapse wire protocol.

pub use synapse::{PROTOCOL_NAME, PROTOCOL_VERSION, ServiceKind};

/// Target service for `engram-client`.
pub const TARGET_SERVICE: ServiceKind = ServiceKind::Engram;

/// Default Unix domain socket filename for connecting to `engramd`.
pub const DEFAULT_SOCKET_NAME: &str = TARGET_SERVICE.default_socket_name();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_engram_service() {
        assert_eq!(TARGET_SERVICE, ServiceKind::Engram);
        assert_eq!(DEFAULT_SOCKET_NAME, "engramd.sock");
    }
}
