//! Deferred standalone supervised agent loop harness for Soma.
//!
//! External harnesses are wrapped first; migrating the `botd-loop` crates from
//! legacy `odonckers/heme` behind the uniform harness contract is deferred.

/// Canonical harness identifier for `heme`.
pub const HARNESS_NAME: &str = "heme";

#[cfg(test)]
mod tests {
    use super::HARNESS_NAME;

    #[test]
    fn harness_name_matches_crate() {
        assert_eq!(HARNESS_NAME, "heme");
    }
}
