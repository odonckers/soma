//! Engram Markdown memory, recall, priming, and workspace docs service for Soma.
//!
//! Embedded/managed by `soma` (Soma Node) by default, or run standalone as `engram`.
//!
//! Store layout, ranking, priming, and Synapse RPC serving are implemented in
//! follow-up issues.

/// Canonical service name reported by `engram`.
pub const SERVICE_NAME: &str = "engram";

#[cfg(test)]
mod tests {
    use super::SERVICE_NAME;

    #[test]
    fn service_name_matches_binary() {
        assert_eq!(SERVICE_NAME, "engram");
    }
}
