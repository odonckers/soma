//! Synapse — the open wire protocol connecting Soma clients and daemons.
//!
//! Wire schemas live in `protocol/client-frame.json` and `protocol/server-frame.json`,
//! and protocol specifications live under `docs/specs/`.

/// Canonical protocol identifier.
pub const PROTOCOL_NAME: &str = "synapse";

/// Current published Synapse wire protocol major version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Logical daemon service speaking the Synapse protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceKind {
    /// Core orchestrator daemon (`somad`).
    Somad,
    /// Durable Markdown memory, recall, priming, and docs daemon (`engramd`).
    Engram,
}

impl ServiceKind {
    /// Returns the default Unix domain socket filename for this service.
    pub const fn default_socket_name(self) -> &'static str {
        match self {
            Self::Somad => "somad.sock",
            Self::Engram => "engramd.sock",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_metadata_is_stable() {
        assert_eq!(PROTOCOL_NAME, "synapse");
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(ServiceKind::Somad.default_socket_name(), "somad.sock");
        assert_eq!(ServiceKind::Engram.default_socket_name(), "engramd.sock");
    }
}
