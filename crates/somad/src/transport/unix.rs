//! Local `0600` Unix domain socket listener with safe kernel peer-credential verification.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tokio::net::{UnixListener, UnixStream};

use crate::fs_util::{current_euid, ensure_private_dir};

/// Safe wrapper around a bound `0600` Unix socket listener inside a `0700` directory.
pub struct LocalUnixListener {
    listener: UnixListener,
    path: PathBuf,
    daemon_euid: u32,
}

impl LocalUnixListener {
    /// Ensures parent directory is `0700`, removes stale socket if present, binds, and chmods `0600`.
    pub fn bind(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_private_dir(parent)?;
        }
        if path.exists() {
            // Only remove stale socket file if it cannot accept a connection.
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("Unix socket {} is already active", path.display()),
                    ));
                }
                Err(_) => {
                    let _ = fs::remove_file(path);
                }
            }
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            daemon_euid: current_euid(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn daemon_euid(&self) -> u32 {
        self.daemon_euid
    }

    /// Accepts a connection and verifies `peer_cred().uid() == daemon_euid` **before reading bytes**.
    pub async fn accept_verified(&self) -> io::Result<(UnixStream, u32)> {
        let (stream, _) = self.listener.accept().await?;
        let cred = stream.peer_cred()?;
        let peer_uid = cred.uid();
        if peer_uid != self.daemon_euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "rejected Unix socket peer uid {peer_uid} (expected {})",
                    self.daemon_euid
                ),
            ));
        }
        Ok((stream, peer_uid))
    }
}

impl Drop for LocalUnixListener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
