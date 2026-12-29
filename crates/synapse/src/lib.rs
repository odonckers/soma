//! Open wire protocol types and contracts for Soma (`somad` and `engram`).
//!
//! Full protocol framing, RPC schemas, and transport contracts are implemented
//! in follow-up issues; this stub keeps the workspace graph wired cleanly.

/// Current Synapse wire protocol version identifier.
pub const PROTOCOL_VERSION: &str = "0.1.0";

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn protocol_version_is_non_empty() {
        assert_ne!(PROTOCOL_VERSION, "");
    }
}
