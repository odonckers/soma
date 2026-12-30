//! Engram Markdown memory, recall, priming, and workspace docs service for Soma.
//!
//! Embedded/managed by `soma` (Soma Node) by default, or run standalone as `engram`.

pub mod authz;
pub mod config;
pub mod index;
pub mod memory_model;
pub mod priming_engine;
pub mod server;
pub mod store;
pub mod time;

pub use authz::{
    admit_record, evaluate_writeback_gate, intersect_vault_scope, invalidate_policy_generation,
};
pub use memory_model::run_dream_consolidation;
pub use store::docs::open_confined_mount_path;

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
