//! Subprocess supervisor for embedding/managing `engram serve --config <path>`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::process::{Child, Command};

/// Supervised `engram` child process handle.
pub struct ManagedEngram {
    child: Child,
    socket_path: PathBuf,
}

impl ManagedEngram {
    /// Spawns `engram_bin serve --config <config_path>` and waits up to `readiness_timeout`
    /// for `socket_path` to appear with `0600` permissions.
    pub async fn spawn(
        engram_bin: impl AsRef<Path>,
        config_path: impl AsRef<Path>,
        socket_path: impl Into<PathBuf>,
        readiness_timeout: Duration,
    ) -> Result<Self, String> {
        let socket_path = socket_path.into();
        if tokio::net::UnixStream::connect(&socket_path).await.is_ok() {
            return Err(format!(
                "socket {} is already accepting connections from another instance",
                socket_path.display()
            ));
        }
        let mut child = Command::new(engram_bin.as_ref())
            .arg("serve")
            .arg("--config")
            .arg(config_path.as_ref())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", engram_bin.as_ref().display()))?;

        let deadline = Instant::now() + readiness_timeout;
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("engram exited prematurely with {status}"));
            }
            if let Ok(meta) = std::fs::metadata(&socket_path)
                && (meta.permissions().mode() & 0o777) == 0o600
                && tokio::net::UnixStream::connect(&socket_path).await.is_ok()
                && child.try_wait().ok().flatten().is_none()
            {
                return Ok(Self { child, socket_path });
            }
            if Instant::now() >= deadline {
                let _ = child.kill().await;
                return Err(format!(
                    "timed out waiting for engram socket {}",
                    socket_path.display()
                ));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Returns the Unix socket path exposed by this managed `engram` process.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Terminates the managed `engram` process cleanly and removes its socket file.
    pub async fn shutdown(mut self) -> Result<(), String> {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        let _ = std::fs::remove_file(&self.socket_path);
        Ok(())
    }
}
