//! Single-writer durable store for `engramd`.

pub mod docs;
pub mod minds;
pub mod terminology;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use synapse::engram::{EngramEvent, EngramResponse};
use synapse::error::ErrorCode;
use synapse::ids::{CommandId, LogId, Sequence};
use uuid::Uuid;

use crate::config::sha256_hex;

/// Store-level error carrying a Synapse [`ErrorCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError {
    pub code: ErrorCode,
    pub message: String,
}

impl StoreError {
    /// Creates a new `StoreError`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for StoreError {}

/// Writes `bytes` to `target` atomically with `0600` permissions, `fsync`ing both file and parent dir.
pub fn write_atomic_0600(target: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| StoreError::new(ErrorCode::Internal, "target path has no parent"))?;
    fs::create_dir_all(parent).map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::now_v7()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| StoreError::new(ErrorCode::Internal, format!("create tmp: {e}")))?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::new(
            ErrorCode::Internal,
            format!("write/fsync tmp: {e}"),
        ));
    }
    fs::rename(&tmp_path, target)
        .map_err(|e| StoreError::new(ErrorCode::Internal, format!("rename tmp: {e}")))?;
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Exclusive single-writer OS file lock (`<state_dir>/store.lock`) using `std::fs::File::try_lock()`.
pub struct StoreLock {
    _file: File,
}

impl StoreLock {
    /// Acquires an exclusive non-blocking lock on `<state_dir>/store.lock`.
    pub fn acquire(state_dir: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(state_dir)
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        let lock_path = state_dir.join("store.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("open store.lock: {e}")))?;
        file.try_lock().map_err(|e| {
            StoreError::new(
                ErrorCode::Unavailable,
                format!("store.lock already held: {e}"),
            )
        })?;
        Ok(Self { _file: file })
    }
}

/// Cached entry in the durable `CommandId` idempotency ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandLedgerEntry {
    pub params_sha256: String,
    pub response: EngramResponse,
}

/// Durable `CommandId` idempotency ledger preventing duplicate mutating execution.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CommandLedger {
    entries: BTreeMap<CommandId, CommandLedgerEntry>,
}

impl CommandLedger {
    /// Loads `<state_dir>/command_ledger.json` if present.
    pub fn load(state_dir: &Path) -> Result<Self, StoreError> {
        let path = state_dir.join("command_ledger.json");
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("read ledger: {e}")))?;
        serde_json::from_str(&raw)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("parse ledger: {e}")))
    }

    /// Computes a deterministic SHA-256 fingerprint of an RPC operation tag and its parameters.
    pub fn hash_params<T: Serialize>(op: &str, params: &T) -> String {
        let bytes = serde_json::to_vec(&(op, params)).unwrap_or_default();
        sha256_hex(&bytes)
    }

    /// Returns all `MemoryId`s referenced by committed `Memory` or `Memories` ledger entries.
    pub fn referenced_memory_ids(&self) -> std::collections::BTreeSet<synapse::ids::MemoryId> {
        let mut ids = std::collections::BTreeSet::new();
        for e in self.entries.values() {
            match &e.response {
                EngramResponse::Memory { memory } => {
                    ids.insert(memory.id);
                }
                EngramResponse::Memories { memories } => {
                    for m in memories {
                        ids.insert(m.id);
                    }
                }
                _ => {}
            }
        }
        ids
    }

    /// Fails closed before mutating state if `command_ledger.json` is not a regular writable path.
    pub fn ensure_writable(state_dir: &Path) -> Result<(), StoreError> {
        let path = state_dir.join("command_ledger.json");
        if path.is_dir() {
            return Err(StoreError::new(
                ErrorCode::Internal,
                format!("command ledger path {} is a directory", path.display()),
            ));
        }
        Ok(())
    }

    /// Looks up a previously committed `CommandId`.
    ///
    /// Returns `Ok(Some(response))` on exact parameter match, `Err(CommandIdTaken)` on mismatch,
    /// or `Ok(None)` if unseen.
    pub fn lookup(
        &self,
        command_id: CommandId,
        params_sha256: &str,
    ) -> Result<Option<EngramResponse>, StoreError> {
        let Some(entry) = self.entries.get(&command_id) else {
            return Ok(None);
        };
        if entry.params_sha256 != params_sha256 {
            return Err(StoreError::new(
                ErrorCode::CommandIdTaken,
                "CommandId already used with different parameters",
            ));
        }
        Ok(Some(entry.response.clone()))
    }

    /// Persists a committed command result atomically.
    /// Does NOT update the in-memory ledger cache if writing `command_ledger.json` fails.
    pub fn record(
        &mut self,
        state_dir: &Path,
        command_id: CommandId,
        params_sha256: String,
        response: EngramResponse,
    ) -> Result<(), StoreError> {
        let mut next = self.clone();
        next.entries.insert(
            command_id,
            CommandLedgerEntry {
                params_sha256,
                response,
            },
        );
        let bytes = serde_json::to_vec(&next)
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        write_atomic_0600(&state_dir.join("command_ledger.json"), &bytes)?;
        *self = next;
        Ok(())
    }
}

/// Persisted sparse event-log record in `<state_dir>/events.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredEvent {
    pub sequence: Sequence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Sequence>,
    pub event: EngramEvent,
}

/// Append-only sparse event log with durable `LogId`.
#[derive(Debug, Clone)]
pub struct EventLog {
    log_id: LogId,
    path: PathBuf,
    events: Vec<StoredEvent>,
}

impl EventLog {
    /// Loads `<state_dir>/log_id` and `<state_dir>/events.jsonl` (creating on first run).
    pub fn load(state_dir: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(state_dir)
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        let log_id_path = state_dir.join("log_id");
        let log_id = if log_id_path.exists() {
            let raw = fs::read_to_string(&log_id_path)
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
            let uuid: Uuid = raw
                .trim()
                .parse()
                .map_err(|e| StoreError::new(ErrorCode::Internal, format!("bad log_id: {e}")))?;
            LogId::from_uuid(uuid)
        } else {
            let id = LogId::from_uuid(Uuid::now_v7());
            write_atomic_0600(&log_id_path, id.to_string().as_bytes())?;
            id
        };

        let path = state_dir.join("events.jsonl");
        let mut events = Vec::new();
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
            for line in raw.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let entry: StoredEvent = serde_json::from_str(line).map_err(|e| {
                    StoreError::new(ErrorCode::Internal, format!("corrupt events.jsonl: {e}"))
                })?;
                events.push(entry);
            }
        }
        Ok(Self {
            log_id,
            path,
            events,
        })
    }

    /// Returns the durable `LogId`.
    pub fn log_id(&self) -> LogId {
        self.log_id
    }

    /// Returns the highest committed sequence number, if any.
    pub fn high_water(&self) -> Option<Sequence> {
        self.events.last().map(|e| e.sequence)
    }

    /// Returns the minimum retained sequence number, if any.
    pub fn min_retained(&self) -> Option<Sequence> {
        self.events.first().map(|e| e.sequence)
    }

    /// Returns all events strictly after `after`.
    pub fn events_after(&self, after: Sequence) -> Vec<StoredEvent> {
        self.events
            .iter()
            .filter(|e| e.sequence > after)
            .cloned()
            .collect()
    }

    /// Fails closed before mutating state if `events.jsonl` is not a regular writable path.
    pub fn ensure_writable(&self) -> Result<(), StoreError> {
        if self.path.is_dir() {
            return Err(StoreError::new(
                ErrorCode::Internal,
                format!("event log path {} is a directory", self.path.display()),
            ));
        }
        Ok(())
    }

    /// Returns the current byte length of `events.jsonl` (0 if missing) and event count.
    pub fn checkpoint(&self) -> (usize, u64) {
        let len = fs::metadata(&self.path).map_or(0, |m| m.len());
        (self.events.len(), len)
    }

    /// Rolls back any events (and any partial trailing bytes) appended since `checkpoint`.
    pub fn rollback_to(&mut self, checkpoint: (usize, u64)) -> Result<(), StoreError> {
        let (prev_count, prev_len) = checkpoint;
        if self.events.len() > prev_count {
            self.events.truncate(prev_count);
        }
        if self.path.is_file() {
            let cur_len = fs::metadata(&self.path)
                .map_err(|e| {
                    StoreError::new(
                        ErrorCode::Internal,
                        format!("rollback stat events.jsonl: {e}"),
                    )
                })?
                .len();
            if cur_len != prev_len {
                let f = OpenOptions::new()
                    .write(true)
                    .open(&self.path)
                    .map_err(|e| {
                        StoreError::new(
                            ErrorCode::Internal,
                            format!("rollback open events.jsonl: {e}"),
                        )
                    })?;
                f.set_len(prev_len)
                    .and_then(|()| f.sync_all())
                    .map_err(|e| {
                        StoreError::new(
                            ErrorCode::Internal,
                            format!("rollback truncate events.jsonl: {e}"),
                        )
                    })?;
            }
        }
        Ok(())
    }

    /// Appends a new event with chained `previous -> sequence` and `fsync`s `events.jsonl`.
    /// Truncates back to the prior byte length if writing fails so partial lines cannot break reopen.
    pub fn append(&mut self, event: EngramEvent) -> Result<StoredEvent, StoreError> {
        let previous = self.high_water();
        let next_seq = Sequence(previous.map_or(1, |s| s.0.saturating_add(1)));
        let stored = StoredEvent {
            sequence: next_seq,
            previous,
            event,
        };
        let mut line = serde_json::to_vec(&stored)
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        line.push(b'\n');

        let prev_len = fs::metadata(&self.path).map_or(0, |m| m.len());
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("open events.jsonl: {e}")))?;
        if let Err(e) = f.write_all(&line).and_then(|()| f.sync_all()) {
            let _ = f.set_len(prev_len).and_then(|()| f.sync_all());
            return Err(StoreError::new(
                ErrorCode::Internal,
                format!("append events.jsonl: {e}"),
            ));
        }

        self.events.push(stored.clone());
        Ok(stored)
    }
}
