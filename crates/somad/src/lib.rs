//! `somad` — core daemon and orchestrator for Soma.

use synapse::ServiceKind;

/// Returns the service kind implemented by this daemon.
pub const fn service_kind() -> ServiceKind {
    ServiceKind::Somad
}

/// Returns the default Unix domain socket filename for `somad`.
pub const fn default_socket_name() -> &'static str {
    service_kind().default_socket_name()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_somad_service_kind() {
        assert_eq!(service_kind(), ServiceKind::Somad);
        assert_eq!(default_socket_name(), "somad.sock");
    }
}
