//! `engram` (`engramd`) — standalone Markdown memory, recall, priming, and workspace docs service.

use synapse::ServiceKind;

/// Returns the service kind implemented by this daemon.
pub const fn service_kind() -> ServiceKind {
    ServiceKind::Engram
}

/// Returns the default Unix domain socket filename for `engramd`.
pub const fn default_socket_name() -> &'static str {
    service_kind().default_socket_name()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_engram_service_kind() {
        assert_eq!(service_kind(), ServiceKind::Engram);
        assert_eq!(default_socket_name(), "engramd.sock");
    }
}
