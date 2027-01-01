//! Soma Node orchestration host for agents, workspaces, Circles, and federation.
//!
//! Internal library crate name: `somad`. User-facing binary name: `soma`.

pub mod authz;
pub mod config;
pub mod engram_bridge;
pub mod executor;
pub mod fs_util;
pub mod group_room;
pub mod harness;
pub mod invites;
pub mod observability;
pub mod profiles_spaces;
pub mod server;
pub mod store;
pub mod tracker_secrets;
pub mod tracker_sync;
pub mod transport;
pub mod worktree;

/// Canonical service name reported by `soma` (Soma Node).
pub const SERVICE_NAME: &str = "soma";

#[cfg(test)]
mod tests {
    use super::SERVICE_NAME;

    #[test]
    fn service_name_matches_binary() {
        assert_eq!(SERVICE_NAME, "soma");
    }
}
