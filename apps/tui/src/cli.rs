//! CLI configuration and `HostEndpoint` construction for `soma-tui`.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use soma_client::{
    ClientAuthConfig, HostEndpoint, ReconnectPolicy, TlsClientConfig, TransportConfig,
};
use synapse::ids::AgentSlug;

/// Keyboard-first Ratatui terminal client for Soma over Synapse.
#[derive(Debug, Clone, Parser)]
#[command(name = "soma-tui", version, about)]
pub struct Cli {
    /// Path to an existing local `somad` Unix owner socket.
    #[arg(long, alias = "socket", conflicts_with = "tcp")]
    pub unix: Option<PathBuf>,

    /// Explicit TCP endpoint (`host:port`) for a `somad` daemon.
    #[arg(long, conflicts_with = "unix")]
    pub tcp: Option<String>,

    /// Logical endpoint label shown in the header.
    #[arg(long, default_value = "soma@local")]
    pub host_label: String,

    /// TLS server name (SNI and verification) for `--tcp` connections.
    #[arg(long)]
    pub tls_server_name: Option<String>,

    /// Expected SHA-256 hex digest of the server leaf certificate (DER).
    #[arg(long)]
    pub tls_pin_sha256: Option<String>,

    /// Path to a PEM CA bundle for TLS verification.
    #[arg(long)]
    pub tls_ca_pem: Option<PathBuf>,

    /// Enable TLS pairing mode (only valid with `--pairing-code`).
    #[arg(long)]
    pub tls_pairing: bool,

    /// Bearer token for authenticated endpoints.
    #[arg(long, conflicts_with = "bearer_env")]
    pub bearer: Option<String>,

    /// Name of an environment variable holding the bearer token.
    #[arg(long, conflicts_with = "bearer")]
    pub bearer_env: Option<String>,

    /// Agent slug when authenticating with a scoped agent bearer token.
    #[arg(long)]
    pub scoped_agent: Option<String>,

    /// One-time Crockford base32 pairing code.
    #[arg(long)]
    pub pairing_code: Option<String>,

    /// Device name sent during pairing.
    #[arg(long, default_value = "soma-tui")]
    pub device_name: String,

    /// Initial workspace slug or ID to select after connecting.
    #[arg(long)]
    pub workspace: Option<String>,

    /// Account identifier used for draft isolation.
    #[arg(long, default_value = "owner")]
    pub account: String,

    /// Disable ANSI color output (also enabled by `NO_COLOR` or `TERM=dumb`).
    #[arg(long)]
    pub no_color: bool,

    /// Use ASCII-only borders, markers, arrows, and ellipses.
    #[arg(long)]
    pub ascii: bool,

    /// Maximum retained log lines per run before head eviction.
    #[arg(long, default_value_t = 2000)]
    pub max_log_lines: usize,
}

impl Cli {
    /// Builds a `soma-client` [`HostEndpoint`] from CLI arguments.
    pub fn build_endpoint(&self) -> Result<HostEndpoint, String> {
        let transport = if let Some(addr) = &self.tcp {
            let tls = self.build_tls_config()?;
            TransportConfig::Tcp {
                addr: addr.clone(),
                tls,
            }
        } else {
            let path = self.resolve_unix_socket()?;
            TransportConfig::Unix { path }
        };

        let auth = self.build_auth_config()?;

        Ok(HostEndpoint::new(self.host_label.clone(), transport)
            .with_auth(auth)
            .with_client_info("soma-tui", env!("CARGO_PKG_VERSION"))
            .with_reconnect(ReconnectPolicy {
                initial_backoff: Duration::from_millis(150),
                max_backoff: Duration::from_secs(5),
                max_attempts: None,
                heartbeat_timeout_factor: 3,
            }))
    }

    fn resolve_unix_socket(&self) -> Result<PathBuf, String> {
        if let Some(path) = &self.unix {
            return Ok(path.clone());
        }
        if let Some(env_sock) = std::env::var_os("SOMA_SOCKET")
            && !env_sock.is_empty()
        {
            return Ok(PathBuf::from(env_sock));
        }
        if let Some(xdg_runtime) = std::env::var_os("XDG_RUNTIME_DIR")
            && !xdg_runtime.is_empty()
        {
            let p = PathBuf::from(xdg_runtime);
            if p.is_absolute() {
                return Ok(p.join("soma").join("somad.sock"));
            }
        }
        if let Some(xdg_state) = std::env::var_os("XDG_STATE_HOME")
            && !xdg_state.is_empty()
        {
            let p = PathBuf::from(xdg_state);
            if p.is_absolute() {
                return Ok(p.join("soma").join("run").join("somad.sock"));
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            return Ok(PathBuf::from(home).join(".local/state/soma/run/somad.sock"));
        }
        Err("no Unix socket specified; pass --unix <path> or --tcp <host:port>".to_owned())
    }

    fn build_tls_config(&self) -> Result<Option<TlsClientConfig>, String> {
        let has_tls_flag = self.tls_server_name.is_some()
            || self.tls_pin_sha256.is_some()
            || self.tls_ca_pem.is_some()
            || self.tls_pairing;
        if !has_tls_flag {
            return Ok(None);
        }
        let server_name = self
            .tls_server_name
            .clone()
            .ok_or_else(|| "--tls-server-name is required when TLS is configured".to_owned())?;
        if let Some(hex) = &self.tls_pin_sha256 {
            let digest = parse_sha256_hex(hex)?;
            return Ok(Some(TlsClientConfig::pinned(server_name, digest)));
        }
        if let Some(ca_path) = &self.tls_ca_pem {
            let pem = fs::read(ca_path)
                .map_err(|e| format!("failed to read --tls-ca-pem {}: {e}", ca_path.display()))?;
            return Ok(Some(TlsClientConfig::with_ca_pem(server_name, pem)));
        }
        if self.tls_pairing {
            if self.pairing_code.is_none() {
                return Err("--tls-pairing requires --pairing-code".to_owned());
            }
            return Ok(Some(TlsClientConfig::pairing(server_name)));
        }
        Err("TLS requires one of --tls-pin-sha256, --tls-ca-pem, or --tls-pairing".to_owned())
    }

    fn build_auth_config(&self) -> Result<ClientAuthConfig, String> {
        if let Some(code) = &self.pairing_code {
            return Ok(ClientAuthConfig::Pair {
                code: code.clone(),
                device_name: self.device_name.clone(),
            });
        }
        let token = if let Some(t) = &self.bearer {
            Some(t.clone())
        } else if let Some(var) = &self.bearer_env {
            Some(std::env::var(var).map_err(|_| format!("environment variable {var} is not set"))?)
        } else {
            None
        };
        if let Some(tok) = token {
            if let Some(slug_raw) = &self.scoped_agent {
                let agent = AgentSlug::parse(slug_raw)
                    .map_err(|e| format!("invalid --scoped-agent: {e}"))?;
                return Ok(ClientAuthConfig::ScopedBearer { agent, token: tok });
            }
            return Ok(ClientAuthConfig::Bearer(tok));
        }
        Ok(ClientAuthConfig::None)
    }
}

/// Parses a 64-character hex SHA-256 digest (allowing optional `:` separators).
pub fn parse_sha256_hex(raw: &str) -> Result<[u8; 32], String> {
    let cleaned: String = raw
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(raw.trim())
        .chars()
        .filter(|c| *c != ':')
        .collect();
    if cleaned.len() != 64 {
        return Err(format!(
            "expected 64 hex chars for SHA-256 pin, got {}",
            cleaned.len()
        ));
    }
    let mut out = [0u8; 32];
    let bytes = cleaned.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character '{}'", char::from(b))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sha256_accepts_plain_and_colon_separated() {
        let plain = "ab".repeat(32);
        let parsed = parse_sha256_hex(&plain).expect("plain hex");
        assert_eq!(parsed, [0xab; 32]);

        let prefixed = format!("sha256:{}", vec!["ab"; 32].join(":"));
        let parsed2 = parse_sha256_hex(&prefixed).expect("prefixed colon hex");
        assert_eq!(parsed2, [0xab; 32]);
    }

    #[test]
    fn parse_sha256_rejects_short_or_invalid() {
        assert!(parse_sha256_hex("deadbeef").is_err());
        assert!(parse_sha256_hex(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn tls_without_pin_or_ca_is_rejected() {
        let cli = Cli {
            unix: None,
            tcp: Some("127.0.0.1:4443".to_owned()),
            host_label: "remote".to_owned(),
            tls_server_name: Some("localhost".to_owned()),
            tls_pin_sha256: None,
            tls_ca_pem: None,
            tls_pairing: false,
            bearer: None,
            bearer_env: None,
            scoped_agent: None,
            pairing_code: None,
            device_name: "test".to_owned(),
            workspace: None,
            account: "owner".to_owned(),
            no_color: false,
            ascii: false,
            max_log_lines: 2000,
        };
        assert!(cli.build_endpoint().is_err());
    }
}
