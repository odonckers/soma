//! Standalone Markdown memory, recall, priming, and workspace docs service for Soma.
//!
//! Store layout, ranking, priming, and Synapse RPC serving are implemented in
//! follow-up issues.

/// Canonical service name reported by `engramd`.
pub const SERVICE_NAME: &str = "engramd";

#[cfg(test)]
mod tests {
    use super::SERVICE_NAME;

    #[test]
    fn service_name_matches_binary() {
        assert_eq!(SERVICE_NAME, "engramd");
    }
}
