//! Rust client SDK for `somad` over the Synapse wire protocol.

pub use synapse::{PROTOCOL_NAME, PROTOCOL_VERSION, ServiceKind};

/// Target service for `soma-client`.
pub const TARGET_SERVICE: ServiceKind = ServiceKind::Somad;

/// Default Unix domain socket filename for connecting to `somad`.
pub const DEFAULT_SOCKET_NAME: &str = TARGET_SERVICE.default_socket_name();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_somad_service() {
        assert_eq!(TARGET_SERVICE, ServiceKind::Somad);
        assert_eq!(DEFAULT_SOCKET_NAME, "somad.sock");
    }
}
