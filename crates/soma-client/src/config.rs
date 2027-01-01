//! Connection, transport, TLS, auth, and reconnect configuration for `soma-client`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use synapse::handshake::{Capability, ClientInfo};
use synapse::ids::AgentSlug;

/// Default per-RPC request timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default outgoing frame channel capacity per connection.
pub const DEFAULT_OUTBOX_CAPACITY: usize = 256;

/// Default broadcast event channel capacity per connection.
pub const DEFAULT_EVENT_BUFFER: usize = 256;

/// TLS verification and pinning configuration for TCP/TLS connections.
///
/// Verification is fail-closed: callers must supply either `ca_pem`,
/// `pinned_cert_sha256`, or `pairing_mode = true` (paired with
/// `ClientAuthConfig::Pair`) so unverified TLS connections are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientConfig {
    /// Expected DNS or IP server name for TLS SNI and verification.
    pub server_name: String,
    /// Optional SHA-256 digest of the server's raw DER leaf certificate.
    pub pinned_cert_sha256: Option<[u8; 32]>,
    /// Optional PEM-encoded CA certificate bundle for standard CA verification.
    pub ca_pem: Option<Vec<u8>>,
    /// Allows trusting a newly-seen leaf cert solely to complete mutual HMAC pairing.
    /// The caller's `ClientAuthConfig::Pair` proof is bound to the leaf cert SHA-256.
    pub pairing_mode: bool,
}

impl TlsClientConfig {
    /// Creates a TLS config pinned to an exact server leaf certificate SHA-256.
    pub fn pinned(server_name: impl Into<String>, cert_sha256: [u8; 32]) -> Self {
        Self {
            server_name: server_name.into(),
            pinned_cert_sha256: Some(cert_sha256),
            ca_pem: None,
            pairing_mode: false,
        }
    }

    /// Creates a TLS config for first-time mutual HMAC device pairing.
    pub fn pairing(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            pinned_cert_sha256: None,
            ca_pem: None,
            pairing_mode: true,
        }
    }

    /// Creates a TLS config validating against a PEM CA bundle.
    pub fn with_ca_pem(server_name: impl Into<String>, ca_pem: Vec<u8>) -> Self {
        Self {
            server_name: server_name.into(),
            pinned_cert_sha256: None,
            ca_pem: Some(ca_pem),
            pairing_mode: false,
        }
    }
}

/// Transport endpoint for connecting to a `somad` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportConfig {
    /// Local Unix domain socket (typically `0600` owner socket or scoped agent socket).
    Unix { path: PathBuf },
    /// TCP socket with optional TLS 1.3 transport security.
    Tcp {
        addr: String,
        tls: Option<TlsClientConfig>,
    },
}

/// Authentication method presented in `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAuthConfig {
    /// Omit auth (valid on local `0600` owner Unix sockets).
    None,
    /// Operator or paired-device bearer token.
    Bearer(String),
    /// Scoped agent bearer token bound to a single agent slug.
    ScopedBearer { agent: AgentSlug, token: String },
    /// First-time pairing using a human-entered Crockford base32 code.
    Pair { code: String, device_name: String },
}

/// Exponential backoff reconnect policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Initial delay before the first reconnect attempt.
    pub initial_backoff: Duration,
    /// Maximum delay cap between reconnect attempts.
    pub max_backoff: Duration,
    /// Maximum reconnect attempts before closing (`None` retries indefinitely).
    pub max_attempts: Option<usize>,
    /// Multiplier for keepalive timeout relative to server `heartbeat_ms`.
    pub heartbeat_timeout_factor: u32,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(10),
            max_attempts: None,
            heartbeat_timeout_factor: 3,
        }
    }
}

impl ReconnectPolicy {
    /// Computes the backoff delay for a 1-indexed reconnect `attempt`.
    pub fn delay_for_attempt(&self, attempt: usize) -> Duration {
        let shift = attempt.saturating_sub(1).min(16);
        let factor = 1u32 << shift;
        let scaled = self.initial_backoff.saturating_mul(factor);
        scaled.min(self.max_backoff)
    }

    /// Returns a policy that never reconnects automatically.
    pub fn disabled() -> Self {
        Self {
            max_attempts: Some(0),
            ..Self::default()
        }
    }
}

/// Full configuration for connecting to a single `somad` host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEndpoint {
    /// Logical key identifying this endpoint inside `SomaClient`.
    pub key: String,
    /// Underlying transport configuration.
    pub transport: TransportConfig,
    /// Authentication credentials.
    pub auth: ClientAuthConfig,
    /// Client identity metadata sent in `ClientHello`.
    pub client_info: ClientInfo,
    /// Capabilities requested during handshake.
    pub requested_capabilities: BTreeSet<Capability>,
    /// Reconnect and heartbeat policy.
    pub reconnect: ReconnectPolicy,
    /// Per-RPC request timeout.
    pub request_timeout: Duration,
    /// Outgoing frame queue capacity.
    pub outbox_capacity: usize,
    /// Broadcast event channel capacity.
    pub event_buffer: usize,
}

impl HostEndpoint {
    /// Creates a new endpoint with canonical `somad` capabilities and defaults.
    pub fn new(key: impl Into<String>, transport: TransportConfig) -> Self {
        Self {
            key: key.into(),
            transport,
            auth: ClientAuthConfig::None,
            client_info: ClientInfo {
                name: crate::CLIENT_NAME.to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            requested_capabilities: default_somad_capabilities(),
            reconnect: ReconnectPolicy::default(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            outbox_capacity: DEFAULT_OUTBOX_CAPACITY,
            event_buffer: DEFAULT_EVENT_BUFFER,
        }
    }

    /// Sets authentication credentials for this endpoint.
    #[must_use]
    pub fn with_auth(mut self, auth: ClientAuthConfig) -> Self {
        self.auth = auth;
        self
    }

    /// Sets custom client metadata sent in `ClientHello`.
    #[must_use]
    pub fn with_client_info(mut self, name: impl Into<String>, version: impl Into<String>) -> Self {
        self.client_info = ClientInfo {
            name: name.into(),
            version: version.into(),
        };
        self
    }

    /// Sets the requested capability set.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: BTreeSet<Capability>) -> Self {
        self.requested_capabilities = capabilities;
        self
    }

    /// Sets the reconnect policy.
    #[must_use]
    pub fn with_reconnect(mut self, reconnect: ReconnectPolicy) -> Self {
        self.reconnect = reconnect;
        self
    }

    /// Sets the per-RPC timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }
}

/// Returns the default set of `somad` capabilities requested by `soma-client`.
pub fn default_somad_capabilities() -> BTreeSet<Capability> {
    [
        Capability::SomadCore,
        Capability::Workflows,
        Capability::StagedIssues,
        Capability::IssueProperties,
        Capability::InboxGrouping,
        Capability::ApprovalsIdempotent,
        Capability::CursorReplay,
        Capability::TurnStreamingCredit,
        Capability::Squads,
        Capability::Autopilots,
        Capability::PeerHandoffs,
        Capability::DevicePairing,
        Capability::ActivityQuery,
        Capability::BotHarnessOverrides,
        Capability::EngramDocGateway,
        Capability::EngramTerminologyGateway,
        Capability::InviteOnboarding,
        Capability::FederatedCatalog,
        Capability::VaultOwnershipQuery,
        Capability::PolicyEpochFence,
        Capability::ExternalTrackers,
        Capability::ProfilesSpaces,
        Capability::GroupChatPairing,
        Capability::RunObservability,
    ]
    .into_iter()
    .collect()
}
