//! Open wire protocol types, framing, replay, visibility, and schemas for Soma (`somad` and `engramd`).
//!
//! Synapse v0.1 (`WIRE_MAJOR = 1`, `PROTOCOL_VERSION = "0.1.0"`) uses one
//! transport-agnostic 4-byte big-endian length-prefixed JSON wire protocol across
//! both `somad` (live orchestration) and `engramd` (durable Markdown memory,
//! recall, priming, and dual-scope documents), while strictly partitioning domain
//! authority into two disjoint service profiles.

pub mod engram;
pub mod envelopes;
pub mod error;
pub mod framing;
pub mod handshake;
pub mod ids;
pub mod replay;
pub mod schema;
pub mod security_kernel;
pub mod somad;
pub mod tracker;
pub mod visibility;

/// Current Synapse wire protocol version identifier.
pub const PROTOCOL_VERSION: &str = "0.1.0";

pub use handshake::WIRE_MAJOR;

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn protocol_version_is_non_empty() {
        assert_ne!(PROTOCOL_VERSION, "");
    }
}
