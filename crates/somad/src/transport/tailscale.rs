//! Tailscale status probing, CGNAT/ULA bind validation, and optional Layer-4 `tailscale serve --tcp`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Stdio;

use serde::Deserialize;
use tokio::process::{Child, Command};

/// Errors produced by Tailscale inspection or bind address validation.
#[derive(Debug, thiserror::Error)]
pub enum TailscaleError {
    #[error("tailscale CLI unavailable or failed: {0}")]
    Unavailable(String),
    #[error("tailscale backend is not running (state: {0})")]
    NotRunning(String),
    #[error("tailscale returned invalid status JSON: {0}")]
    InvalidStatus(String),
    #[error("forbidden bind address '{addr}': {reason}")]
    ForbiddenBind { addr: String, reason: String },
}

/// Extracted local Tailscale identity information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleStatus {
    pub backend_state: String,
    pub dns_name: Option<String>,
    pub tailscale_ips: Vec<IpAddr>,
}

/// Injectable inspector trait for offline unit/integration testing.
pub trait TailscaleInspector: Send + Sync {
    fn inspect(&self) -> Result<TailscaleStatus, TailscaleError>;
}

/// Production inspector invoking `tailscale status --json`.
#[derive(Debug, Default)]
pub struct CliTailscaleInspector;

impl TailscaleInspector for CliTailscaleInspector {
    fn inspect(&self) -> Result<TailscaleStatus, TailscaleError> {
        let output = std::process::Command::new("tailscale")
            .args(["status", "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| TailscaleError::Unavailable(e.to_string()))?;
        if !output.status.success() {
            return Err(TailscaleError::Unavailable(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        parse_tailscale_status_json(&output.stdout)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawTailscaleStatus {
    #[serde(default)]
    backend_state: String,
    #[serde(default)]
    #[serde(rename = "Self")]
    self_node: Option<RawSelfNode>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawSelfNode {
    #[serde(default, rename = "DNSName")]
    dns_name: String,
    #[serde(default, rename = "TailscaleIPs")]
    tailscale_ips: Vec<String>,
}

/// Parses raw `tailscale status --json` output into a typed `TailscaleStatus`.
pub fn parse_tailscale_status_json(bytes: &[u8]) -> Result<TailscaleStatus, TailscaleError> {
    let raw: RawTailscaleStatus =
        serde_json::from_slice(bytes).map_err(|e| TailscaleError::InvalidStatus(e.to_string()))?;
    if raw.backend_state != "Running" {
        return Err(TailscaleError::NotRunning(raw.backend_state));
    }
    let self_node = raw.self_node.ok_or_else(|| {
        TailscaleError::InvalidStatus("missing Self node in tailscale status".to_owned())
    })?;
    let mut ips = Vec::new();
    for s in self_node.tailscale_ips {
        if let Ok(ip) = s.parse::<IpAddr>() {
            ips.push(ip);
        }
    }
    let dns_name = (!self_node.dns_name.is_empty())
        .then(|| self_node.dns_name.trim_end_matches('.').to_owned());
    Ok(TailscaleStatus {
        backend_state: raw.backend_state,
        dns_name,
        tailscale_ips: ips,
    })
}

/// Returns true if `ip` lies inside Tailscale CGNAT (`100.64.0.0/10`) or ULA (`fd7a:115c:a1e0::/48`).
pub fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 100 && (octets[1] & 0b1100_0000) == 64
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
        }
    }
}

/// Validates a remote listener bind address against Tailscale-first fail-closed rules.
///
/// Rejects wildcard (`0.0.0.0`, `::`) and non-Tailscale LAN/WAN addresses.
/// Permits loopback (`127.0.0.1`, `::1`) and Tailscale CGNAT/ULA addresses.
pub fn validate_remote_bind_addr(
    raw: &str,
    inspector: Option<&dyn TailscaleInspector>,
) -> Result<(SocketAddr, Option<TailscaleStatus>), TailscaleError> {
    let addr: SocketAddr = raw.parse().map_err(|_| TailscaleError::ForbiddenBind {
        addr: raw.to_owned(),
        reason: "must be a valid IP:port socket address".to_owned(),
    })?;
    let ip = addr.ip();
    if ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) || ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
        return Err(TailscaleError::ForbiddenBind {
            addr: raw.to_owned(),
            reason: "wildcard bind addresses (0.0.0.0 / ::) are forbidden".to_owned(),
        });
    }
    if ip.is_loopback() {
        let status = inspector.map(TailscaleInspector::inspect).transpose()?;
        return Ok((addr, status));
    }
    if !is_tailscale_ip(ip) {
        return Err(TailscaleError::ForbiddenBind {
            addr: raw.to_owned(),
            reason: "non-Tailscale LAN/WAN bind addresses are forbidden; bind loopback or a Tailscale IP"
                .to_owned(),
        });
    }
    let Some(insp) = inspector else {
        return Err(TailscaleError::Unavailable(
            "Tailscale inspector required for Tailscale IP binds".to_owned(),
        ));
    };
    let status = insp.inspect()?;
    if !status.tailscale_ips.contains(&ip) {
        return Err(TailscaleError::ForbiddenBind {
            addr: raw.to_owned(),
            reason: format!("IP {ip} is not assigned to this host's Tailscale interface"),
        });
    }
    Ok((addr, Some(status)))
}

/// Spawns a supervised raw Layer-4 `tailscale serve --tcp=<port> tcp://127.0.0.1:<local_port>` child.
///
/// Using raw TCP passthrough preserves end-to-end TLS 1.3 DER cert pinning and RFC 9266 mTLS channel binding.
pub fn spawn_tailscale_serve_tcp(external_port: u16, local_port: u16) -> std::io::Result<Child> {
    Command::new("tailscale")
        .args([
            "serve",
            &format!("--tcp={external_port}"),
            &format!("tcp://127.0.0.1:{local_port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
}
