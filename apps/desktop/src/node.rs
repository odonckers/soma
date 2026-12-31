#![allow(dead_code)]
//! Local Soma Node attach, single-flight spawn lock, and lifecycle management.
//!
//! Enforces the Apple Ecosystem First invariant from `docs/design/soma-clients.md` §8.3:
//! - Soma Desktop always attaches to a local `soma` node over Unix socket.
//! - Desktop **never** connects directly to external/remote Soma Nodes.
//! - Existing healthy compatible nodes are attached as `ExternalService` and never stopped.
//! - Bundled `soma up` is spawned **only** on confirmed absence after lock & stale-PID checks.
//! - Transient timeout, permission denied, or protocol mismatch produce recovery state with zero spawns.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use soma_client::{ClientError, HostConnection, HostEndpoint, ReconnectPolicy, TransportConfig};
use synapse::handshake::WIRE_MAJOR;

/// Whether the local Soma Node was already running or spawned by this Desktop instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeOwnership {
    ExternalService,
    DesktopManaged,
}

impl NodeOwnership {
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::ExternalService => "External",
            Self::DesktopManaged => "Managed",
        }
    }

    #[must_use]
    pub const fn can_stop_on_quit(self) -> bool {
        matches!(self, Self::DesktopManaged)
    }
}

/// Result of probing the local `soma` Unix socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Healthy socket responded with a compatible `WIRE_MAJOR` handshake.
    Healthy {
        wire_major: u32,
        protocol_version: String,
        host_name: String,
    },
    /// Socket exists or listener responded, but `WIRE_MAJOR` is incompatible.
    VersionMismatch {
        client_major: u32,
        node_major: u32,
        node_version: String,
    },
    /// Confirmed absent (socket missing or connection refused with no live PID lock).
    Absent { reason: String },
    /// Permission denied accessing socket or state directory. Never spawn.
    PermissionDenied { reason: String },
    /// Transient timeout waiting for handshake. Never spawn.
    TimedOut { reason: String },
    /// Another error preventing attachment. Never spawn.
    Error { reason: String },
}

impl ProbeOutcome {
    /// Only confirmed absence permits spawning a bundled `soma` process.
    #[must_use]
    pub const fn permits_managed_spawn(&self) -> bool {
        matches!(self, Self::Absent { .. })
    }
}

/// Lifecycle state surfaced in the toolbar pill and recovery banners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeLifecycleState {
    Probing,
    Connected {
        ownership: NodeOwnership,
        node_name: String,
        protocol_version: String,
        socket_path: PathBuf,
        pid: Option<u32>,
    },
    Spawning {
        socket_path: PathBuf,
    },
    VersionMismatch {
        client_major: u32,
        node_major: u32,
        node_version: String,
        socket_path: PathBuf,
    },
    Disconnected {
        ownership: NodeOwnership,
        last_synced_label: String,
        reason: String,
    },
    RecoveryRequired {
        title: String,
        detail: String,
        socket_path: PathBuf,
    },
}

impl NodeLifecycleState {
    #[must_use]
    pub fn pill_label(&self) -> String {
        match self {
            Self::Probing => "soma@local · Probing".to_owned(),
            Self::Connected {
                ownership,
                node_name,
                ..
            } => format!("{node_name} · {}", ownership.badge_label()),
            Self::Spawning { .. } => "soma@local · Starting".to_owned(),
            Self::VersionMismatch { .. } => "soma@local · Mismatch".to_owned(),
            Self::Disconnected { ownership, .. } => {
                format!("soma@local · Offline ({})", ownership.badge_label())
            }
            Self::RecoveryRequired { .. } => "soma@local · Recovery".to_owned(),
        }
    }

    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::Disconnected { .. }
                | Self::VersionMismatch { .. }
                | Self::RecoveryRequired { .. }
        )
    }

    #[must_use]
    pub const fn ownership(&self) -> Option<NodeOwnership> {
        match self {
            Self::Connected { ownership, .. } | Self::Disconnected { ownership, .. } => {
                Some(*ownership)
            }
            Self::Spawning { .. } => Some(NodeOwnership::DesktopManaged),
            Self::Probing | Self::VersionMismatch { .. } | Self::RecoveryRequired { .. } => None,
        }
    }
}

/// Resolution paths for bundled `soma` and sibling `engram` helper binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledBinaries {
    pub soma: PathBuf,
    pub engram: Option<PathBuf>,
}

impl BundledBinaries {
    /// Resolves `soma` and sibling `engram` relative to the current executable bundle,
    /// falling back to `SOMA_BIN` / `ENGRAM_BIN` env vars for local dev/testing.
    /// Does not rely on developer binaries being on `PATH`.
    #[must_use]
    pub fn resolve() -> Option<Self> {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));

        let soma = std::env::var_os("SOMA_BIN")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| {
                exe_dir.as_ref().and_then(|dir| {
                    let candidates = [
                        dir.join("soma"),
                        dir.join("../Resources/bin/soma"),
                        dir.join("../Helpers/soma"),
                    ];
                    candidates.into_iter().find(|p| p.is_file())
                })
            })?;

        let engram = std::env::var_os("ENGRAM_BIN")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| {
                let soma_dir = soma.parent()?;
                let candidates = [
                    soma_dir.join("engram"),
                    soma_dir.join("../Resources/bin/engram"),
                ];
                candidates.into_iter().find(|p| p.is_file())
            })
            .or_else(|| {
                exe_dir.as_ref().and_then(|dir| {
                    let candidates = [dir.join("engram"), dir.join("../Resources/bin/engram")];
                    candidates.into_iter().find(|p| p.is_file())
                })
            });

        Some(Self { soma, engram })
    }

    /// Builds a child `PATH` prepending the bundled binary directory so `soma`'s default
    /// `engram` lookup succeeds even when launched from Finder with minimal `PATH`.
    #[must_use]
    pub fn child_path_env(&self, existing: Option<&OsString>) -> OsString {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(dir) = self.engram.as_ref().and_then(|p| p.parent()) {
            dirs.push(dir.to_path_buf());
        }
        if let Some(dir) = self.soma.parent()
            && !dirs.iter().any(|d| d == dir)
        {
            dirs.push(dir.to_path_buf());
        }
        let mut joined = std::env::join_paths(dirs).unwrap_or_default();
        if let Some(old) = existing
            && !old.is_empty()
        {
            if !joined.is_empty() {
                joined.push(":");
            }
            joined.push(old);
        }
        joined
    }
}

/// Default local XDG state directory (`$XDG_STATE_HOME/soma` or `~/.local/state/soma`).
#[must_use]
pub fn default_state_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("SOMA_STATE_DIR")
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit);
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return p.join("soma");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/state/soma");
    }
    PathBuf::from(".local/state/soma")
}

/// Default local XDG runtime directory (`$XDG_RUNTIME_DIR/soma`, falling back to
/// `$XDG_STATE_HOME/soma/run` when unset or relative, as on default macOS).
#[must_use]
pub fn default_runtime_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return p.join("soma");
        }
    }
    default_state_dir().join("run")
}

/// Default local socket path for an explicit `--state-dir` (`<state_dir>/run/somad.sock`).
#[must_use]
pub fn socket_path_for(state_dir: &Path) -> PathBuf {
    state_dir.join("run/somad.sock")
}

/// OS-held exclusive lock file guarding managed `soma up` spawns.
///
/// Uses `File::try_lock()` (advisory flock/fcntl lock) without unlinking the file
/// so concurrent contenders can never delete another live process's lock.
#[derive(Debug)]
pub struct SpawnLock {
    _file: File,
}

impl SpawnLock {
    /// Attempts to acquire an exclusive OS-held lock on `<state_dir>/run/desktop-spawn.lock`.
    pub fn acquire(state_dir: &Path) -> Result<Self, String> {
        Self::acquire_in_run_dir(&state_dir.join("run"))
    }

    /// Attempts to acquire an exclusive OS-held lock on `<run_dir>/desktop-spawn.lock`.
    pub fn acquire_in_run_dir(run_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(run_dir)
            .map_err(|e| format!("failed to create {}: {e}", run_dir.display()))?;
        let path = run_dir.join("desktop-spawn.lock");

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|err| format!("cannot open spawn lock {}: {err}", path.display()))?;

        match file.try_lock() {
            Ok(()) => {
                let _ = file.set_len(0);
                let _ = writeln!(file, "{}", std::process::id());
                let _ = file.flush();
                Ok(Self { _file: file })
            }
            Err(std::fs::TryLockError::WouldBlock) => Err(format!(
                "another Soma Desktop launch holds spawn lock {}",
                path.display()
            )),
            Err(std::fs::TryLockError::Error(err)) => Err(format!(
                "cannot acquire spawn lock {}: {err}",
                path.display()
            )),
        }
    }
}

/// Checks whether a local PID is currently running via `kill -0` (zero `unsafe`).
#[allow(dead_code)]
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Classifies a `ClientError` from probing the local socket into a strict `ProbeOutcome`.
#[must_use]
pub fn classify_probe_error(err: &ClientError, socket_path: &Path) -> ProbeOutcome {
    match err {
        ClientError::Transport(io_err) => match io_err.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                ProbeOutcome::Absent {
                    reason: format!("{}: {io_err}", socket_path.display()),
                }
            }
            std::io::ErrorKind::PermissionDenied => ProbeOutcome::PermissionDenied {
                reason: format!("permission denied accessing {}", socket_path.display()),
            },
            std::io::ErrorKind::TimedOut => ProbeOutcome::TimedOut {
                reason: format!("timed out connecting to {}", socket_path.display()),
            },
            _ => ProbeOutcome::Error {
                reason: io_err.to_string(),
            },
        },
        ClientError::Timeout => ProbeOutcome::TimedOut {
            reason: err.to_string(),
        },
        ClientError::Protocol(msg) => {
            let lowered = msg.to_ascii_lowercase();
            if lowered.contains("major")
                || lowered.contains("version")
                || lowered.contains("mismatch")
            {
                ProbeOutcome::VersionMismatch {
                    client_major: WIRE_MAJOR,
                    node_major: 0,
                    node_version: msg.clone(),
                }
            } else {
                ProbeOutcome::Error {
                    reason: msg.clone(),
                }
            }
        }
        other => ProbeOutcome::Error {
            reason: other.to_string(),
        },
    }
}

/// Probes `socket_path` with a Synapse handshake using a bounded timeout.
pub async fn probe_local_socket(
    socket_path: &Path,
    timeout: Duration,
) -> (ProbeOutcome, Option<HostConnection>) {
    match fs::metadata(socket_path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (
                ProbeOutcome::Absent {
                    reason: format!("socket {} not found", socket_path.display()),
                },
                None,
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return (
                ProbeOutcome::PermissionDenied {
                    reason: format!("permission denied on {}", socket_path.display()),
                },
                None,
            );
        }
        Err(err) => {
            return (
                ProbeOutcome::Error {
                    reason: format!("metadata error on {}: {err}", socket_path.display()),
                },
                None,
            );
        }
    }

    let endpoint = HostEndpoint::new(
        "local",
        TransportConfig::Unix {
            path: socket_path.to_path_buf(),
        },
    )
    .with_client_info("soma-desktop", env!("CARGO_PKG_VERSION"))
    .with_reconnect(ReconnectPolicy::default())
    .with_request_timeout(timeout);

    match tokio::time::timeout(timeout, HostConnection::connect(endpoint)).await {
        Err(_) => (
            ProbeOutcome::TimedOut {
                reason: format!(
                    "handshake timed out after {}ms on {}",
                    timeout.as_millis(),
                    socket_path.display()
                ),
            },
            None,
        ),
        Ok(Ok(conn)) => {
            if let Some(hello) = conn.server_hello() {
                if hello.wire_version != WIRE_MAJOR {
                    let node_major = hello.wire_version;
                    let node_version = hello.protocol_version.clone();
                    conn.close();
                    return (
                        ProbeOutcome::VersionMismatch {
                            client_major: WIRE_MAJOR,
                            node_major,
                            node_version,
                        },
                        None,
                    );
                }
                (
                    ProbeOutcome::Healthy {
                        wire_major: hello.wire_version,
                        protocol_version: hello.protocol_version.clone(),
                        host_name: hello.server.server_name.to_string(),
                    },
                    Some(conn),
                )
            } else {
                conn.close();
                (
                    ProbeOutcome::Error {
                        reason: "handshake completed without ServerHello".to_owned(),
                    },
                    None,
                )
            }
        }
        Ok(Err(err)) => (classify_probe_error(&err, socket_path), None),
    }
}

/// Handle to a `soma up` child process spawned by Soma Desktop.
pub struct ManagedSomaProcess {
    child: Child,
    pub pid: u32,
}

impl ManagedSomaProcess {
    /// Spawns `soma up` (passing `--state-dir` only when explicitly provided)
    /// with bundled `engram` on `PATH`.
    pub fn spawn_opt(
        bins: &BundledBinaries,
        state_dir: Option<&Path>,
        no_engram: bool,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(&bins.soma);
        cmd.arg("up");
        if let Some(dir) = state_dir {
            cmd.arg("--state-dir").arg(dir);
        }
        if no_engram {
            cmd.arg("--no-engram");
        }
        let existing_path = std::env::var_os("PATH");
        cmd.env("PATH", bins.child_path_env(existing_path.as_ref()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", bins.soma.display()))?;
        let pid = child.id();
        Ok(Self { child, pid })
    }

    /// Spawns `soma up --state-dir <state_dir>` with bundled `engram` on `PATH`.
    pub fn spawn(
        bins: &BundledBinaries,
        state_dir: &Path,
        no_engram: bool,
    ) -> Result<Self, String> {
        Self::spawn_opt(bins, Some(state_dir), no_engram)
    }

    /// Stops the managed node cleanly (never called for `ExternalService`).
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Detaches from the managed node, leaving it running after Desktop exits.
    #[allow(clippy::unused_self)]
    pub fn detach(self) {
        // Dropping `Child` in Rust leaves the process running without killing it.
    }
}

/// Connects to an existing local Soma Node or spawns one if and only if confirmed absent.
#[allow(clippy::too_many_lines)]
pub async fn attach_or_spawn(
    state_dir: &Path,
    socket_path: &Path,
    no_engram: bool,
    timeout: Duration,
) -> (
    NodeLifecycleState,
    Option<HostConnection>,
    Option<ManagedSomaProcess>,
) {
    let (probe, conn) = probe_local_socket(socket_path, timeout).await;
    match probe {
        ProbeOutcome::Healthy {
            protocol_version,
            host_name,
            ..
        } => (
            NodeLifecycleState::Connected {
                ownership: NodeOwnership::ExternalService,
                node_name: host_name,
                protocol_version,
                socket_path: socket_path.to_path_buf(),
                pid: None,
            },
            conn,
            None,
        ),
        ProbeOutcome::VersionMismatch {
            client_major,
            node_major,
            node_version,
        } => (
            NodeLifecycleState::VersionMismatch {
                client_major,
                node_major,
                node_version,
                socket_path: socket_path.to_path_buf(),
            },
            None,
            None,
        ),
        ProbeOutcome::PermissionDenied { reason } => (
            NodeLifecycleState::RecoveryRequired {
                title: "Socket permission denied".to_owned(),
                detail: reason,
                socket_path: socket_path.to_path_buf(),
            },
            None,
            None,
        ),
        ProbeOutcome::TimedOut { reason } => (
            NodeLifecycleState::RecoveryRequired {
                title: "Local Soma Node timed out".to_owned(),
                detail: reason,
                socket_path: socket_path.to_path_buf(),
            },
            None,
            None,
        ),
        ProbeOutcome::Error { reason } => (
            NodeLifecycleState::RecoveryRequired {
                title: "Could not attach to local Soma Node".to_owned(),
                detail: reason,
                socket_path: socket_path.to_path_buf(),
            },
            None,
            None,
        ),
        ProbeOutcome::Absent { .. } => {
            let run_dir = socket_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| state_dir.join("run"), Path::to_path_buf);
            let Ok(_lock) = SpawnLock::acquire_in_run_dir(&run_dir) else {
                // Re-probe once in case a concurrent launch just brought the socket up.
                let (reprobe, reprobe_conn) = probe_local_socket(socket_path, timeout).await;
                if let ProbeOutcome::Healthy {
                    protocol_version,
                    host_name,
                    ..
                } = reprobe
                {
                    return (
                        NodeLifecycleState::Connected {
                            ownership: NodeOwnership::ExternalService,
                            node_name: host_name,
                            protocol_version,
                            socket_path: socket_path.to_path_buf(),
                            pid: None,
                        },
                        reprobe_conn,
                        None,
                    );
                }
                return (
                    NodeLifecycleState::RecoveryRequired {
                        title: "Concurrent node launch in progress".to_owned(),
                        detail:
                            "Another Soma Desktop instance holds the spawn lock. Retry in a moment."
                                .to_owned(),
                        socket_path: socket_path.to_path_buf(),
                    },
                    None,
                    None,
                );
            };

            // Re-probe AFTER acquiring the exclusive lock: only fresh confirmed absence
            // under the lock permits spawning a bundled node (prevents A/B double-spawn race).
            let (locked_probe, locked_conn) = probe_local_socket(socket_path, timeout).await;
            match locked_probe {
                ProbeOutcome::Healthy {
                    protocol_version,
                    host_name,
                    ..
                } => {
                    return (
                        NodeLifecycleState::Connected {
                            ownership: NodeOwnership::ExternalService,
                            node_name: host_name,
                            protocol_version,
                            socket_path: socket_path.to_path_buf(),
                            pid: None,
                        },
                        locked_conn,
                        None,
                    );
                }
                ProbeOutcome::VersionMismatch {
                    client_major,
                    node_major,
                    node_version,
                } => {
                    return (
                        NodeLifecycleState::VersionMismatch {
                            client_major,
                            node_major,
                            node_version,
                            socket_path: socket_path.to_path_buf(),
                        },
                        None,
                        None,
                    );
                }
                ProbeOutcome::PermissionDenied { reason } => {
                    return (
                        NodeLifecycleState::RecoveryRequired {
                            title: "Socket permission denied".to_owned(),
                            detail: reason,
                            socket_path: socket_path.to_path_buf(),
                        },
                        None,
                        None,
                    );
                }
                ProbeOutcome::TimedOut { reason } => {
                    return (
                        NodeLifecycleState::RecoveryRequired {
                            title: "Local Soma Node timed out".to_owned(),
                            detail: reason,
                            socket_path: socket_path.to_path_buf(),
                        },
                        None,
                        None,
                    );
                }
                ProbeOutcome::Error { reason } => {
                    return (
                        NodeLifecycleState::RecoveryRequired {
                            title: "Could not attach to local Soma Node".to_owned(),
                            detail: reason,
                            socket_path: socket_path.to_path_buf(),
                        },
                        None,
                        None,
                    );
                }
                ProbeOutcome::Absent { .. } => {}
            }

            let Some(bins) = BundledBinaries::resolve() else {
                return (
                    NodeLifecycleState::RecoveryRequired {
                        title: "Bundled soma binary not found".to_owned(),
                        detail:
                            "Package Soma.app with bundled `soma` (and `engram`) or set SOMA_BIN."
                                .to_owned(),
                        socket_path: socket_path.to_path_buf(),
                    },
                    None,
                    None,
                );
            };

            let explicit = if socket_path == default_runtime_dir().join("somad.sock")
                && std::env::var_os("SOMA_STATE_DIR").is_none()
            {
                None
            } else {
                Some(state_dir)
            };
            let mut proc = match ManagedSomaProcess::spawn_opt(&bins, explicit, no_engram) {
                Ok(p) => p,
                Err(err) => {
                    return (
                        NodeLifecycleState::RecoveryRequired {
                            title: "Failed to start local Soma Node".to_owned(),
                            detail: err,
                            socket_path: socket_path.to_path_buf(),
                        },
                        None,
                        None,
                    );
                }
            };

            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if socket_path.exists() {
                    let (p, c) = probe_local_socket(socket_path, Duration::from_millis(800)).await;
                    if let ProbeOutcome::Healthy {
                        protocol_version,
                        host_name,
                        ..
                    } = p
                    {
                        return (
                            NodeLifecycleState::Connected {
                                ownership: NodeOwnership::DesktopManaged,
                                node_name: host_name,
                                protocol_version,
                                socket_path: socket_path.to_path_buf(),
                                pid: Some(proc.pid),
                            },
                            c,
                            Some(proc),
                        );
                    }
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }

            proc.stop();
            (
                NodeLifecycleState::RecoveryRequired {
                    title: "Local Soma Node did not become ready".to_owned(),
                    detail: format!(
                        "Timed out waiting for {} after spawning bundled soma.",
                        socket_path.display()
                    ),
                    socket_path: socket_path.to_path_buf(),
                },
                None,
                None,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(1);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(format!("/tmp/sdn-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        p
    }

    #[test]
    fn only_absent_permits_managed_spawn() {
        assert!(
            ProbeOutcome::Absent {
                reason: "gone".into()
            }
            .permits_managed_spawn()
        );
        assert!(
            !ProbeOutcome::PermissionDenied {
                reason: "eperm".into()
            }
            .permits_managed_spawn()
        );
        assert!(
            !ProbeOutcome::TimedOut {
                reason: "slow".into()
            }
            .permits_managed_spawn()
        );
        assert!(
            !ProbeOutcome::VersionMismatch {
                client_major: 1,
                node_major: 2,
                node_version: "2.0".into(),
            }
            .permits_managed_spawn()
        );
        assert!(
            !ProbeOutcome::Error {
                reason: "bad".into()
            }
            .permits_managed_spawn()
        );
    }

    #[test]
    fn external_service_cannot_be_stopped_on_quit() {
        assert!(!NodeOwnership::ExternalService.can_stop_on_quit());
        assert!(NodeOwnership::DesktopManaged.can_stop_on_quit());
    }

    #[test]
    fn spawn_lock_blocks_concurrent_acquisition_and_recovers_stale() {
        let dir = temp_dir("lock");
        {
            let _first = SpawnLock::acquire(&dir).expect("first lock succeeds");
            assert!(SpawnLock::acquire(&dir).is_err(), "second lock must fail");
        }
        // After drop, acquiring succeeds again.
        let second = SpawnLock::acquire(&dir).expect("lock after drop succeeds");
        drop(second);

        // Stale PID lock is reclaimed automatically.
        let lock_path = dir.join("run/desktop-spawn.lock");
        fs::write(&lock_path, "999999\n").expect("write stale lock");
        let reclaimed = SpawnLock::acquire(&dir).expect("stale lock reclaimed");
        drop(reclaimed);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_path_env_prepends_bundled_dir() {
        let bins = BundledBinaries {
            soma: PathBuf::from("/Applications/Soma.app/Contents/MacOS/soma"),
            engram: Some(PathBuf::from(
                "/Applications/Soma.app/Contents/MacOS/engram",
            )),
        };
        let existing = OsString::from("/usr/bin:/bin");
        let merged = bins
            .child_path_env(Some(&existing))
            .to_string_lossy()
            .into_owned();
        assert!(merged.starts_with("/Applications/Soma.app/Contents/MacOS:"));
        assert!(merged.ends_with("/usr/bin:/bin"));
    }

    #[test]
    fn classify_probe_error_handles_permission_timeout_and_absent() {
        let sock = Path::new("/tmp/test.sock");
        let perm =
            ClientError::Transport(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(matches!(
            classify_probe_error(&perm, sock),
            ProbeOutcome::PermissionDenied { .. }
        ));

        let refused =
            ClientError::Transport(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert!(matches!(
            classify_probe_error(&refused, sock),
            ProbeOutcome::Absent { .. }
        ));

        let timeout = ClientError::Timeout;
        assert!(matches!(
            classify_probe_error(&timeout, sock),
            ProbeOutcome::TimedOut { .. }
        ));
    }
}
