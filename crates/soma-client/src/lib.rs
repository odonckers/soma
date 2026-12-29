//! Rust SDK client for `somad` over the Synapse wire protocol.
//!
//! Transport framing, session streaming, and typed RPC methods are implemented
//! in follow-up issues.

/// Canonical client identifier for `soma-client`.
pub const CLIENT_NAME: &str = "soma-client";

#[cfg(test)]
mod tests {
    use super::CLIENT_NAME;

    #[test]
    fn client_name_matches_crate() {
        assert_eq!(CLIENT_NAME, "soma-client");
    }
}
