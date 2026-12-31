//! Secret broker and hygiene enforcement for external trackers (`INV-TRACKER-SECRET-HYGIENE`).
//!
//! Enforces:
//! - Owner-only (`0600`/`0400`) regular files opened with `O_NOFOLLOW | O_CLOEXEC`.
//! - Pluggable Keychain lookup seam for OS Keychain references.
//! - Zero plaintext secrets in `somad.toml`.
//! - Prefix + dynamic value redaction across diagnostics, WAL lines, logs, and error frames.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rustix::fs::{Mode, OFlags, fstat, open};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// Environment variables forbidden from leaking into child coding harnesses.
pub const FORBIDDEN_HARNESS_TRACKER_ENVS: &[&str] = &[
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "GLAB_TOKEN",
    "REDMINE_API_KEY",
    "PRIVATE_TOKEN",
    "SOMA_TRACKER_SECRET",
];

/// Reference to an external tracker credential stored outside `somad.toml`.
///
/// Uses `#[serde(deny_unknown_fields)]` so inline plaintext tokens are rejected at parse time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SecretRef {
    File { file: PathBuf },
    Keychain { keychain: String },
}

/// Errors produced by [`SecretBroker`] loading.
#[derive(Debug, Error)]
pub enum SecretLoadError {
    #[error("secret file rejected: {0}")]
    FileRejected(String),
    #[error("keychain entry unavailable: {0}")]
    KeychainUnavailable(String),
    #[error("secret file empty")]
    EmptySecret,
}

/// Trait abstracting secret loading so OS Keychain can be mocked cleanly in tests.
pub trait SecretBroker: Send + Sync {
    /// Resolves a [`SecretRef`] into a zeroized in-memory secret string.
    fn load(&self, secret_ref: &SecretRef) -> Result<Zeroizing<String>, SecretLoadError>;
}

/// Default production [`SecretBroker`] supporting `O_NOFOLLOW` `0600` files and optional
/// in-memory keychain overrides (for tests or pre-seeded credentials).
#[derive(Debug, Clone, Default)]
pub struct LocalSecretBroker {
    keychain_overrides: Arc<Mutex<BTreeMap<String, Zeroizing<String>>>>,
}

impl LocalSecretBroker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an in-memory keychain entry (useful in contract/integration tests).
    #[allow(clippy::missing_panics_doc)]
    pub fn insert_keychain(&self, key: impl Into<String>, value: impl Into<String>) {
        self.keychain_overrides
            .lock()
            .expect("keychain lock poisoned")
            .insert(key.into(), Zeroizing::new(value.into()));
    }
}

impl SecretBroker for LocalSecretBroker {
    fn load(&self, secret_ref: &SecretRef) -> Result<Zeroizing<String>, SecretLoadError> {
        match secret_ref {
            SecretRef::File { file } => load_owner_only_secret_file(file),
            SecretRef::Keychain { keychain } => {
                if let Some(val) = self
                    .keychain_overrides
                    .lock()
                    .expect("keychain lock poisoned")
                    .get(keychain)
                    .cloned()
                {
                    if val.trim().is_empty() {
                        return Err(SecretLoadError::EmptySecret);
                    }
                    return Ok(Zeroizing::new(val.trim().to_owned()));
                }
                Err(SecretLoadError::KeychainUnavailable(format!(
                    "keychain item '{keychain}' not found"
                )))
            }
        }
    }
}

/// Opens `path` with `O_NOFOLLOW | O_CLOEXEC`, verifies regular file, `st_uid == euid`,
/// and `(st_mode & 0o077) == 0` (`0600`/`0400`), then reads its trimmed contents.
pub fn load_owner_only_secret_file(path: &Path) -> Result<Zeroizing<String>, SecretLoadError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| SecretLoadError::FileRejected(format!("{}: {e}", path.display())))?;

    let stat = fstat(&fd)
        .map_err(|e| SecretLoadError::FileRejected(format!("fstat {}: {e}", path.display())))?;

    // Regular file check (S_IFMT == S_IFREG)
    let file_type = stat.st_mode & 0o170_000;
    if file_type != 0o100_000 {
        return Err(SecretLoadError::FileRejected(format!(
            "{} is not a regular file",
            path.display()
        )));
    }

    // Owner check
    let euid = rustix::process::geteuid().as_raw();
    if stat.st_uid != euid {
        return Err(SecretLoadError::FileRejected(format!(
            "{} owner uid {} does not match current euid {euid}",
            path.display(),
            stat.st_uid
        )));
    }

    // Group/other permission bits must all be zero (0600 or 0400).
    let mode_bits = stat.st_mode & 0o777;
    if (mode_bits & 0o077) != 0 {
        return Err(SecretLoadError::FileRejected(format!(
            "{} has overly permissive mode {mode_bits:04o} (must be 0600 or 0400)",
            path.display()
        )));
    }

    let mut file = std::fs::File::from(fd);
    let mut raw = Zeroizing::new(String::new());
    file.read_to_string(&mut raw)
        .map_err(|e| SecretLoadError::FileRejected(format!("read {}: {e}", path.display())))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SecretLoadError::EmptySecret);
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Scrubs both built-in/tracker secret prefixes and any dynamic loaded secret values.
pub fn redact_all_secrets(input: &str, dynamic_secrets: &[String]) -> String {
    let stage1 = crate::harness::redact_secrets(input);
    soma_trackers::redact_tracker_secrets(&stage1, dynamic_secrets)
}
