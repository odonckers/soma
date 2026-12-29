//! Core multi-agent daemon and orchestrator for Soma.
//!
//! Runtime scheduling, authorization topology, harness adapters, and Synapse
//! RPC serving are implemented in follow-up issues.

/// Canonical service name reported by `somad`.
pub const SERVICE_NAME: &str = "somad";

#[cfg(test)]
mod tests {
    use super::SERVICE_NAME;

    #[test]
    fn service_name_matches_crate() {
        assert_eq!(SERVICE_NAME, "somad");
    }
}
