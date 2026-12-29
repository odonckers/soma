//! `heme` — deferred standalone supervised agent loop harness.
//!
//! External harnesses (Antigravity, Codex, Claude Code, `OpenCode`, Mistral Vibe)
//! come first behind Soma's uniform harness contract; legacy `botd-loop`,
//! `botd-loop-tools`, and `botd-loop-ffi` crates are cataloged in `docs/legacy-audit.md`.

/// Canonical harness identifier.
pub const HARNESS_NAME: &str = "heme";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_harness_name() {
        assert_eq!(HARNESS_NAME, "heme");
    }
}
