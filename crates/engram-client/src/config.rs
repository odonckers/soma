//! Client endpoint, TLS, and deadline configuration for `engram-client`.

use std::path::PathBuf;
use std::time::Duration;

use synapse::handshake::ClientAuth;
use synapse::ids::CertFingerprint;

/// Transport endpoint for connecting to `engramd`.
#[derive(Debug, Clone)]
pub enum EngramEndpoint {
    /// Local `0600` Unix domain socket.
    Unix { path: PathBuf },
    /// Remote or loopback TCP socket protected by TLS 1.3 (and optional mTLS).
    TcpTls {
        addr: String,
        server_name: String,
        tls: TlsClientConfig,
    },
}

/// TLS 1.3 configuration for [`EngramEndpoint::TcpTls`].
#[derive(Debug, Clone, Default)]
pub struct TlsClientConfig {
    /// Optional CA root certificate PEM/DER path.
    pub ca_cert_path: Option<PathBuf>,
    /// Optional pinned server leaf certificate DER SHA-256 fingerprint (fail-closed).
    pub pinned_fingerprint: Option<CertFingerprint>,
    /// Optional client mTLS certificate chain PEM/DER path.
    pub client_cert_path: Option<PathBuf>,
    /// Optional client mTLS private key PEM/PK8 path.
    pub client_key_path: Option<PathBuf>,
}

/// Monotonic deadline configuration enforced by `engram-client`.
#[derive(Debug, Clone, Copy)]
pub struct DeadlineConfig {
    pub unix_connect: Duration,
    pub tcp_connect: Duration,
    pub handshake: Duration,
    pub prime: Duration,
    pub rpc: Duration,
}

impl Default for DeadlineConfig {
    fn default() -> Self {
        Self {
            unix_connect: Duration::from_millis(500),
            tcp_connect: Duration::from_secs(2),
            handshake: Duration::from_secs(1),
            prime: Duration::from_millis(150),
            rpc: Duration::from_secs(3),
        }
    }
}

/// Complete client connection configuration.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub endpoint: EngramEndpoint,
    pub client_name: String,
    pub client_version: String,
    pub auth: Option<ClientAuth>,
    pub deadlines: DeadlineConfig,
}

impl ClientConfig {
    /// Builds a default config targeting a local Unix socket.
    pub fn unix(path: impl Into<PathBuf>) -> Self {
        Self {
            endpoint: EngramEndpoint::Unix { path: path.into() },
            client_name: crate::CLIENT_NAME.to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            auth: None,
            deadlines: DeadlineConfig::default(),
        }
    }
}
