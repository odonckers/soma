//! `raybot` — companion Raycast client integration for Soma.
//!
//! The legacy TypeScript Raycast extension source (`odonckers/raybot`) is
//! cataloged in `docs/legacy-audit.md` and speaks the published Synapse schemas
//! under `protocol/`.

/// Canonical companion app identifier.
pub const APP_NAME: &str = "raybot";

/// Returns the Synapse protocol version targeted by `raybot`.
pub const fn protocol_version() -> u32 {
    synapse::PROTOCOL_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_workspace_synapse_version() {
        assert_eq!(APP_NAME, "raybot");
        assert_eq!(protocol_version(), synapse::PROTOCOL_VERSION);
    }
}
