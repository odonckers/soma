//! Safe POSIX filesystem, permission, `fsync`, timestamp, and digest helpers.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use synapse::ids::Timestamp;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

/// Returns the effective UID of the current daemon process without `unsafe`.
pub fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Ensures `dir` exists with mode `0700`.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    sync_dir(dir)?;
    Ok(())
}

/// Calls `fsync` on a directory path.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    let handle = File::open(dir)?;
    handle.sync_all()
}

/// Opens a file for append with mode `0600`.
pub fn open_private_append(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Classifies whether an atomic write failed before or after `rename(2)` replaced the target.
#[derive(Debug)]
pub enum AtomicWriteError {
    /// Target path was NOT modified; callers may safely roll back in-memory state.
    BeforeRename(io::Error),
    /// `rename(2)` already replaced the target path before `chmod`/`fsync` failed.
    /// Callers MUST NOT roll back in-memory state, because disk already has the new contents.
    AfterRename(io::Error),
}

impl AtomicWriteError {
    pub fn into_io(self) -> io::Error {
        match self {
            Self::BeforeRename(err) | Self::AfterRename(err) => err,
        }
    }
}

/// Atomically writes `bytes` to `path` with mode `0600` and `fsync`s both file and parent dir,
/// reporting whether any error occurred before or after `rename(2)`.
pub fn write_private_atomic_staged(path: &Path, bytes: &[u8]) -> Result<(), AtomicWriteError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(AtomicWriteError::BeforeRename)?;

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp_path: PathBuf = parent.join(format!(".{file_name}.tmp-{}", Uuid::new_v4()));

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AtomicWriteError::BeforeRename(err));
    }

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(AtomicWriteError::AfterRename)?;
    sync_dir(parent).map_err(AtomicWriteError::AfterRename)?;
    Ok(())
}

/// Atomically writes `bytes` to `path` with mode `0600` and `fsync`s both file and parent dir.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_private_atomic_staged(path, bytes).map_err(AtomicWriteError::into_io)
}

/// Encodes raw bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a lowercase/uppercase hexadecimal string into raw bytes.
pub fn hex_decode(raw: &str) -> Result<Vec<u8>, String> {
    if !raw.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_owned());
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit '{}'", b as char)),
    }
}

/// Computes SHA-256 of `bytes` and returns lowercase hex string.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

/// Computes raw 32-byte SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time equality check for byte slices.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Current UTC Unix epoch seconds.
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Formats a Unix epoch timestamp (seconds) as canonical RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
#[allow(clippy::missing_panics_doc)]
pub fn format_unix_secs(secs: i64) -> Timestamp {
    let dt = OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let formatted = dt
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    Timestamp::parse(&formatted)
        .unwrap_or_else(|_| Timestamp::parse("1970-01-01T00:00:00Z").expect("valid epoch"))
}

/// Current UTC timestamp as validated Synapse [`Timestamp`].
pub fn now_timestamp() -> Timestamp {
    format_unix_secs(now_unix_secs())
}

/// Parses an RFC 3339 UTC timestamp string into Unix epoch seconds.
pub fn parse_rfc3339_unix_secs(raw: &str) -> Result<i64, String> {
    let dt = OffsetDateTime::parse(raw, &Rfc3339)
        .map_err(|e| format!("invalid RFC 3339 timestamp '{raw}': {e}"))?;
    Ok(dt.unix_timestamp())
}

/// Reads a JSON file from disk if it exists.
pub fn read_json_optional<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => {
            let value = serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Some(value))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Writes a value as pretty JSON atomically with mode `0600`, distinguishing
/// failures before vs. after `rename(2)`.
pub fn write_json_atomic_staged<T: serde::Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), AtomicWriteError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| {
        AtomicWriteError::BeforeRename(io::Error::new(io::ErrorKind::InvalidData, e))
    })?;
    write_private_atomic_staged(path, &bytes)
}

/// Writes a value as pretty JSON atomically with mode `0600`.
pub fn write_json_atomic<T: serde::Serialize>(path: &Path, value: &T) -> io::Result<()> {
    write_json_atomic_staged(path, value).map_err(AtomicWriteError::into_io)
}

/// Resolves a relative path against `base_dir` (absolute paths are returned as-is).
pub fn resolve_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_timestamp_format_and_parse() {
        let ts = format_unix_secs(1_798_560_000);
        assert!(ts.as_str().ends_with('Z'));
        assert_eq!(parse_rfc3339_unix_secs(ts.as_str()).unwrap(), 1_798_560_000);
    }

    #[test]
    fn hex_and_constant_time() {
        let raw = b"soma-node";
        let enc = hex_encode(raw);
        assert_eq!(hex_decode(&enc).unwrap(), raw);
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"ab", b"abc"));
    }
}
