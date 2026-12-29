//! Rust SDK client for `engramd` over the Synapse wire protocol.
//!
//! Memory curation, recall, and priming RPC methods are implemented in
//! follow-up issues.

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
