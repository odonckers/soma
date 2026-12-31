//! Unmerged `agent_mind` and `shared_mind` Markdown vault storage.
//!
//! Layout:
//! - `<state_dir>/minds/<vault_id>/<memory_id>.md` (`0600`, canonical `+++` TOML front matter + UTF-8 body)
//! - `<state_dir>/minds/<vault_id>/forgotten/<memory_id>.md` (tombstones)
//! - `<state_dir>/clocks/<mind_hash>.json` (holiday-invariant active-day clock)
//! - `<state_dir>/working_self/<mind_hash>.json` (working-self goals)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use synapse::engram::{
    DataClassification, IntegrityTier, MemoryCues, MemoryKind, MemoryRecord, SensitiveTag,
    SourceRef, TaintLabel, TriggerRecord, VaultId, WorkingSelfRecord,
};
use synapse::error::ErrorCode;
use synapse::ids::{ItemId, MemoryId, Timestamp};
use synapse::visibility::MindScope;
use uuid::Uuid;

use crate::authz::{DeclassificationRecord, RecordAudience, RecordAuthMeta, RecordStatus};
use crate::config::sha256_hex;
use crate::store::{StoreError, write_atomic_0600};
use crate::time::{now_timestamp, today_utc_day};

/// Namespace UUID for deterministic `UUIDv5` IDs assigned to minimal imported Markdown notes.
const IMPORT_NOTE_NAMESPACE: Uuid = Uuid::from_bytes([
    0x3a, 0x84, 0x11, 0x6c, 0x2b, 0x9e, 0x45, 0xa7, 0x80, 0x19, 0x4c, 0xd2, 0xe7, 0xf1, 0x22, 0x50,
]);

/// Canonical front-matter metadata persisted inside `+++ ... +++` in each `.md` memory file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryFrontMatter {
    pub id: MemoryId,
    pub vault_id: VaultId,
    pub kind: MemoryKind,
    pub mind: MindScope,
    pub source_type: String,
    pub source_trust: String,
    pub written_by: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<MemoryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<MemoryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<Timestamp>,
    #[serde(default)]
    pub use_count: u32,
    #[serde(default)]
    pub last_used_day: Option<String>,
    #[serde(default)]
    pub recorded_active_day: u64,
    #[serde(default)]
    pub last_used_active_day: u64,
    #[serde(default)]
    pub successes: u32,
    #[serde(default)]
    pub failures: u32,
    #[serde(default = "default_salience")]
    pub salience: f64,
    #[serde(default = "default_stability")]
    pub stability_days: f64,
    #[serde(default)]
    pub outcome_salience_set: bool,
    #[serde(default)]
    pub gist: Option<String>,
    pub recorded_at: Timestamp,
    pub revision: u64,
    #[serde(default)]
    pub status: Option<RecordStatus>,
    #[serde(default)]
    pub audience: Option<RecordAudience>,
    #[serde(default)]
    pub classification: DataClassification,
    #[serde(default)]
    pub integrity_tier: IntegrityTier,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub sensitive_tags: BTreeSet<SensitiveTag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "MemoryCues::is_empty")]
    pub cues: MemoryCues,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outcome_signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_refs: Vec<SourceRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derived_from: Vec<MemoryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declassified_by: Option<DeclassificationRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub payload: BTreeMap<String, String>,
}

fn default_salience() -> f64 {
    0.5
}

fn default_stability() -> f64 {
    3.162_277_660_168_379_5 // 10^0.5
}

/// Complete on-disk memory entry (front matter + UTF-8 Markdown body).
#[derive(Debug, Clone)]
pub struct StoredMemory {
    pub meta: MemoryFrontMatter,
    pub content: String,
}

impl StoredMemory {
    /// Converts into the wire [`MemoryRecord`] representation.
    pub fn to_wire(&self) -> MemoryRecord {
        MemoryRecord {
            id: self.meta.id,
            kind: self.meta.kind,
            mind: self.meta.mind.clone(),
            content: self.content.clone(),
            source_type: self.meta.source_type.clone(),
            source_trust: self.meta.source_trust.clone(),
            written_by: self.meta.written_by.clone(),
            pinned: self.meta.pinned,
            superseded_by: self.meta.superseded_by,
            valid_to: self.meta.valid_to.clone(),
            use_count: self.meta.use_count,
            recorded_at: self.meta.recorded_at.clone(),
            revision: self.meta.revision,
        }
    }

    /// Extracts [`RecordAuthMeta`] for `admit_record`.
    pub fn auth_meta(&self) -> RecordAuthMeta {
        RecordAuthMeta {
            vault_id: self.meta.vault_id,
            record_id: self.meta.id,
            status: self.meta.status.unwrap_or(RecordStatus::Active),
            audience: self
                .meta
                .audience
                .clone()
                .unwrap_or(RecordAudience::VaultDefault),
            classification: self.meta.classification,
            source_refs: self.meta.source_refs.clone(),
            derived_from: self.meta.derived_from.clone(),
        }
    }

    /// Computes a deterministic hash of this record's audience for per-audience dreaming.
    pub fn audience_hash(&self) -> String {
        let json = serde_json::to_vec(
            &self
                .meta
                .audience
                .clone()
                .unwrap_or(RecordAudience::VaultDefault),
        )
        .unwrap_or_default();
        sha256_hex(&json)
    }

    /// Returns the record's taint label for lattice joins during consolidation.
    pub fn taint_label(&self) -> TaintLabel {
        let conf_audience = match &self.meta.audience {
            Some(RecordAudience::Principals { ids }) => ids.clone(),
            _ => BTreeSet::new(),
        };
        TaintLabel {
            conf_audience,
            integrity_tier: self.meta.integrity_tier,
            sensitive_tags: self.meta.sensitive_tags.clone(),
        }
    }

    /// Serializes as canonical `+++` TOML front matter followed by UTF-8 Markdown body.
    pub fn to_markdown(&self) -> Result<String, StoreError> {
        let toml_str = toml::to_string(&self.meta)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("toml serialize: {e}")))?;
        Ok(format!("+++\n{toml_str}+++\n\n{}\n", self.content))
    }

    /// Parses canonical `+++` TOML front matter + UTF-8 body.
    pub fn parse_markdown(raw: &str) -> Result<Self, StoreError> {
        let trimmed = raw.strip_prefix("+++\n").ok_or_else(|| {
            StoreError::new(ErrorCode::Malformed, "missing opening +++ front matter")
        })?;
        let Some((fm_str, rest)) = trimmed.split_once("\n+++\n") else {
            return Err(StoreError::new(
                ErrorCode::Malformed,
                "missing closing +++ front matter",
            ));
        };
        let meta: MemoryFrontMatter = toml::from_str(fm_str)
            .map_err(|e| StoreError::new(ErrorCode::Malformed, format!("invalid TOML fm: {e}")))?;
        let without_leading = rest.strip_prefix('\n').unwrap_or(rest);
        let content = without_leading
            .strip_suffix('\n')
            .unwrap_or(without_leading)
            .to_owned();
        Ok(Self { meta, content })
    }
}

/// Persisted holiday-invariant active-day clock for a mind.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveClockState {
    pub mind: MindScope,
    pub active_day: String,
    pub active_day_index: u64,
    pub last_calendar_day: String,
}

/// Persisted working-self goals snapshot for a mind.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkingSelfState {
    pub mind: MindScope,
    pub goals: Vec<String>,
    pub active_day: String,
    pub revision: u64,
}

impl WorkingSelfState {
    /// Converts into wire [`WorkingSelfRecord`].
    pub fn to_wire(&self) -> WorkingSelfRecord {
        WorkingSelfRecord {
            mind: self.mind.clone(),
            summary: self.goals.join("; "),
            active_day: self.active_day.clone(),
            revision: self.revision,
        }
    }
}

/// Deterministic filename key for a [`MindScope`].
pub fn mind_hash(mind: &MindScope) -> String {
    let json = serde_json::to_vec(mind).unwrap_or_default();
    sha256_hex(&json)[..24].to_owned()
}

/// Previous state snapshot for rolling back a single memory slot.
pub type MemoryRollback = (VaultId, MemoryId, Option<StoredMemory>);

/// Manages unmerged Markdown mind vaults, clocks, and working-self files.
#[derive(Debug)]
pub struct MindStore {
    state_dir: PathBuf,
    data_dir: PathBuf,
    memories: BTreeMap<(VaultId, MemoryId), StoredMemory>,
}

impl MindStore {
    /// Strictly validates every `.md` file under `<state_dir>/minds/<vault_id>/`.
    /// Fails closed on any unreadable or unparseable Markdown record.
    pub fn validate_dir(state_dir: &Path) -> Result<(), StoreError> {
        let minds_root = state_dir.join("minds");
        if !minds_root.exists() {
            return Ok(());
        }
        let vault_dirs = fs::read_dir(&minds_root)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("read minds dir: {e}")))?;
        for v_entry in vault_dirs {
            let v_path = v_entry
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?
                .path();
            if !v_path.is_dir() {
                continue;
            }
            for f_entry in fs::read_dir(&v_path)
                .map_err(|e| StoreError::new(ErrorCode::Internal, format!("read vault dir: {e}")))?
            {
                let f_path = f_entry
                    .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?
                    .path();
                if f_path.extension().and_then(|s| s.to_str()) != Some("md") {
                    continue;
                }
                let raw = fs::read_to_string(&f_path).map_err(|e| {
                    StoreError::new(
                        ErrorCode::Malformed,
                        format!("unreadable markdown {}: {e}", f_path.display()),
                    )
                })?;
                StoredMemory::parse_markdown(&raw).map_err(|e| {
                    StoreError::new(
                        ErrorCode::Malformed,
                        format!("corrupt markdown {}: {}", f_path.display(), e.message),
                    )
                })?;
            }
        }
        let clocks_root = state_dir.join("clocks");
        if clocks_root.exists() {
            for entry in fs::read_dir(&clocks_root).map_err(|e| {
                StoreError::new(ErrorCode::Internal, format!("read clocks dir: {e}"))
            })? {
                let path = entry
                    .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?
                    .path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                let raw = fs::read_to_string(&path).map_err(|e| {
                    StoreError::new(
                        ErrorCode::Malformed,
                        format!("unreadable clock {}: {e}", path.display()),
                    )
                })?;
                serde_json::from_str::<ActiveClockState>(&raw).map_err(|e| {
                    StoreError::new(
                        ErrorCode::Malformed,
                        format!("corrupt clock {}: {e}", path.display()),
                    )
                })?;
            }
        }
        let ws_root = state_dir.join("working_self");
        if ws_root.exists() {
            for entry in fs::read_dir(&ws_root).map_err(|e| {
                StoreError::new(ErrorCode::Internal, format!("read working_self dir: {e}"))
            })? {
                let path = entry
                    .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?
                    .path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                let raw = fs::read_to_string(&path).map_err(|e| {
                    StoreError::new(
                        ErrorCode::Malformed,
                        format!("unreadable working_self {}: {e}", path.display()),
                    )
                })?;
                serde_json::from_str::<WorkingSelfState>(&raw).map_err(|e| {
                    StoreError::new(
                        ErrorCode::Malformed,
                        format!("corrupt working_self {}: {e}", path.display()),
                    )
                })?;
            }
        }
        Ok(())
    }

    /// Loads all Markdown memory files across `<data_dir>/minds/<vault_id>/` while storing
    /// clocks and working-self state under `<state_dir>`.
    pub fn load_split(state_dir: &Path, data_dir: &Path) -> Result<Self, StoreError> {
        let minds_root = data_dir.join("minds");
        fs::create_dir_all(&minds_root)
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        fs::create_dir_all(state_dir.join("clocks"))
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        fs::create_dir_all(state_dir.join("working_self"))
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;

        let mut memories = BTreeMap::new();
        if let Ok(vault_dirs) = fs::read_dir(&minds_root) {
            for v_entry in vault_dirs.flatten() {
                let v_path = v_entry.path();
                if !v_path.is_dir() {
                    continue;
                }
                if let Ok(files) = fs::read_dir(&v_path) {
                    for f_entry in files.flatten() {
                        let f_path = f_entry.path();
                        if f_path.extension().and_then(|s| s.to_str()) != Some("md") {
                            continue;
                        }
                        let Ok(raw) = fs::read_to_string(&f_path) else {
                            continue;
                        };
                        if let Ok(mem) = StoredMemory::parse_markdown(&raw) {
                            memories.insert((mem.meta.vault_id, mem.meta.id), mem);
                        }
                    }
                }
            }
        }

        Ok(Self {
            state_dir: state_dir.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
            memories,
        })
    }

    /// Loads all Markdown memory files across `<state_dir>/minds/<vault_id>/`.
    pub fn load(state_dir: &Path) -> Result<Self, StoreError> {
        Self::load_split(state_dir, state_dir)
    }

    fn memory_path(&self, vault_id: VaultId, memory_id: MemoryId) -> PathBuf {
        self.data_dir
            .join("minds")
            .join(vault_id.to_string())
            .join(format!("{memory_id}.md"))
    }

    fn forgotten_path(&self, vault_id: VaultId, memory_id: MemoryId) -> PathBuf {
        self.data_dir
            .join("minds")
            .join(vault_id.to_string())
            .join("forgotten")
            .join(format!("{memory_id}.md"))
    }

    /// Writes a memory record durably to its `.md` file and updates the in-memory map.
    pub fn put(&mut self, memory: StoredMemory) -> Result<StoredMemory, StoreError> {
        let md = memory.to_markdown()?;
        let path = self.memory_path(memory.meta.vault_id, memory.meta.id);
        write_atomic_0600(&path, md.as_bytes())?;
        self.memories
            .insert((memory.meta.vault_id, memory.meta.id), memory.clone());
        Ok(memory)
    }

    /// Restores a memory slot to its previous state (rewriting `prev` or deleting the file if `None`).
    pub fn restore_exact(
        &mut self,
        prev: Option<StoredMemory>,
        vault_id: VaultId,
        memory_id: MemoryId,
    ) -> Result<(), StoreError> {
        if let Some(mem) = prev {
            let _ = self.put(mem)?;
        } else {
            self.memories.remove(&(vault_id, memory_id));
            let path = self.memory_path(vault_id, memory_id);
            if path.is_file() {
                fs::remove_file(&path)
                    .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
            }
        }
        Ok(())
    }

    /// Restores a batch of previously snapshotted memory slots.
    pub fn restore_batch(&mut self, prevs: Vec<MemoryRollback>) {
        for (vid, mid, prev) in prevs.into_iter().rev() {
            let _ = self.restore_exact(prev, vid, mid);
        }
    }

    /// Restores a forgotten memory back to active storage and removes its tombstone file.
    pub fn restore_forgotten(&mut self, prev: StoredMemory) {
        let vid = prev.meta.vault_id;
        let mid = prev.meta.id;
        let _ = self.put(prev);
        let tomb = self.forgotten_path(vid, mid);
        if tomb.is_file() {
            let _ = fs::remove_file(tomb);
        }
    }

    /// Moves a memory record to `forgotten/` tombstone directory.
    /// Does not remove the record from in-memory state until disk writes succeed.
    pub fn forget(&mut self, vault_id: VaultId, memory_id: MemoryId) -> Result<(), StoreError> {
        let Some(mut mem) = self.memories.get(&(vault_id, memory_id)).cloned() else {
            return Err(StoreError::new(ErrorCode::NotFound, "memory not found"));
        };
        mem.meta.status = Some(RecordStatus::Forgotten);
        mem.meta.revision = mem.meta.revision.saturating_add(1);
        let md = mem.to_markdown()?;
        write_atomic_0600(&self.forgotten_path(vault_id, memory_id), md.as_bytes())?;
        let active_path = self.memory_path(vault_id, memory_id);
        if active_path.exists()
            && let Err(e) = fs::remove_file(&active_path)
        {
            let _ = fs::remove_file(self.forgotten_path(vault_id, memory_id));
            return Err(StoreError::new(ErrorCode::Internal, e.to_string()));
        }
        self.memories.remove(&(vault_id, memory_id));
        Ok(())
    }

    /// Looks up a memory by `(vault_id, memory_id)`.
    pub fn get(&self, vault_id: VaultId, memory_id: MemoryId) -> Option<&StoredMemory> {
        self.memories.get(&(vault_id, memory_id))
    }

    /// Finds a memory by `memory_id` across all vaults.
    pub fn find_by_id(&self, memory_id: MemoryId) -> Option<&StoredMemory> {
        self.memories.values().find(|m| m.meta.id == memory_id)
    }

    /// Returns true if `memory_id` exists in active storage or as a tombstone in `forgotten/`.
    pub fn has_memory_or_tombstone(&self, memory_id: MemoryId) -> bool {
        if self.find_by_id(memory_id).is_some() {
            return true;
        }
        let minds_root = self.data_dir.join("minds");
        let Ok(vault_dirs) = fs::read_dir(&minds_root) else {
            return false;
        };
        let fname = format!("{memory_id}.md");
        vault_dirs.flatten().any(|v| {
            let p = v.path().join("forgotten").join(&fname);
            p.is_file()
        })
    }

    /// Iterates over all stored active/candidate/superseded memories.
    pub fn all_memories(&self) -> impl Iterator<Item = &StoredMemory> {
        self.memories.values()
    }

    /// Returns all memories stored in `vault_id`.
    pub fn vault_memories(&self, vault_id: VaultId) -> Vec<&StoredMemory> {
        self.memories
            .iter()
            .filter(|((vid, _), _)| *vid == vault_id)
            .map(|(_, m)| m)
            .collect()
    }

    /// Returns triggers derived from active memories matching `mind`.
    pub fn list_triggers(&self, mind: &MindScope) -> Vec<TriggerRecord> {
        let mut out = Vec::new();
        for m in self.memories.values() {
            if &m.meta.mind != mind {
                continue;
            }
            for (idx, cue) in m.meta.triggers.iter().enumerate() {
                let id_key = format!("trigger:{}:{idx}", m.meta.id);
                let tid =
                    ItemId::from_uuid(Uuid::new_v5(&IMPORT_NOTE_NAMESPACE, id_key.as_bytes()));
                out.push(TriggerRecord {
                    trigger_id: tid,
                    mind: mind.clone(),
                    cue_pattern: cue.clone(),
                    action: m.content.clone(),
                    enabled: m.meta.status.unwrap_or(RecordStatus::Active) == RecordStatus::Active,
                });
            }
        }
        out
    }

    /// Snapshots raw bytes of a mind's clock JSON file (if present).
    /// Fails closed on any read error other than `NotFound`.
    pub fn snapshot_clock(&self, mind: &MindScope) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self
            .state_dir
            .join("clocks")
            .join(format!("{}.json", mind_hash(mind)));
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::new(
                ErrorCode::Internal,
                format!("read clock {}: {e}", path.display()),
            )),
        }
    }

    /// Restores raw bytes of a mind's clock JSON file (or removes it if `None`).
    pub fn restore_clock(&self, mind: &MindScope, prev: Option<Vec<u8>>) {
        let path = self
            .state_dir
            .join("clocks")
            .join(format!("{}.json", mind_hash(mind)));
        match prev {
            Some(bytes) => {
                let _ = write_atomic_0600(&path, &bytes);
            }
            None => {
                if path.is_file() {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    /// Snapshots raw bytes of a mind's working-self JSON file (if present).
    /// Fails closed on any read error other than `NotFound`.
    pub fn snapshot_working_self(&self, mind: &MindScope) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self
            .state_dir
            .join("working_self")
            .join(format!("{}.json", mind_hash(mind)));
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::new(
                ErrorCode::Internal,
                format!("read working_self {}: {e}", path.display()),
            )),
        }
    }

    /// Restores raw bytes of a mind's working-self JSON file (or removes it if `None`).
    pub fn restore_working_self(&self, mind: &MindScope, prev: Option<Vec<u8>>) {
        let path = self
            .state_dir
            .join("working_self")
            .join(format!("{}.json", mind_hash(mind)));
        match prev {
            Some(bytes) => {
                let _ = write_atomic_0600(&path, &bytes);
            }
            None => {
                if path.is_file() {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    /// Loads or initializes the holiday-invariant active-day clock for `mind`.
    pub fn get_active_clock(&self, mind: &MindScope) -> ActiveClockState {
        let path = self
            .state_dir
            .join("clocks")
            .join(format!("{}.json", mind_hash(mind)));
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(state) = serde_json::from_str::<ActiveClockState>(&raw)
        {
            return state;
        }
        let today = today_utc_day();
        ActiveClockState {
            mind: mind.clone(),
            active_day: today.clone(),
            active_day_index: 0,
            last_calendar_day: today,
        }
    }

    /// Advances the active-day clock by exactly `+1` active day when `calendar_day` changes
    /// (holiday-invariant: gaps of multiple calendar days only advance by 1 active day).
    pub fn advance_active_clock(
        &self,
        mind: &MindScope,
        calendar_day: &str,
    ) -> Result<ActiveClockState, StoreError> {
        let mut state = self.get_active_clock(mind);
        if state.last_calendar_day != calendar_day {
            calendar_day.clone_into(&mut state.active_day);
            calendar_day.clone_into(&mut state.last_calendar_day);
            state.active_day_index = state.active_day_index.saturating_add(1);
            let path = self
                .state_dir
                .join("clocks")
                .join(format!("{}.json", mind_hash(mind)));
            let bytes = serde_json::to_vec_pretty(&state)
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
            write_atomic_0600(&path, &bytes)?;
        }
        Ok(state)
    }

    /// Loads the working-self goals snapshot for `mind`.
    pub fn get_working_self(&self, mind: &MindScope) -> WorkingSelfState {
        let path = self
            .state_dir
            .join("working_self")
            .join(format!("{}.json", mind_hash(mind)));
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(state) = serde_json::from_str::<WorkingSelfState>(&raw)
        {
            return state;
        }
        let clock = self.get_active_clock(mind);
        WorkingSelfState {
            mind: mind.clone(),
            goals: Vec::new(),
            active_day: clock.active_day,
            revision: 0,
        }
    }

    /// Persists updated working-self goals for `mind`.
    pub fn set_working_self(
        &self,
        mind: &MindScope,
        goals: Vec<String>,
    ) -> Result<WorkingSelfState, StoreError> {
        let prev = self.get_working_self(mind);
        let clock = self.get_active_clock(mind);
        let next = WorkingSelfState {
            mind: mind.clone(),
            goals,
            active_day: clock.active_day,
            revision: prev.revision.saturating_add(1),
        };
        let path = self
            .state_dir
            .join("working_self")
            .join(format!("{}.json", mind_hash(mind)));
        let bytes = serde_json::to_vec_pretty(&next)
            .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        write_atomic_0600(&path, &bytes)?;
        Ok(next)
    }

    /// Exports all authorized memories in `mind` as a byte-length-prefixed Markdown bundle
    /// so arbitrary body content (including delimiter-like markers) round-trips losslessly.
    pub fn export_bundle(&self, records: &[&StoredMemory]) -> Result<(String, u32), StoreError> {
        use std::fmt::Write as _;
        let mut out = String::new();
        for rec in records {
            let md = rec.to_markdown()?;
            let _ = write!(out, "<!-- engram-len:{} -->\n{md}", md.len());
        }
        let count = u32::try_from(records.len()).unwrap_or(u32::MAX);
        Ok((out, count))
    }

    /// Imports a bundle of `+++` Markdown notes (length-prefixed or single-record, or legacy
    /// delimiter-separated) or minimal plain notes assigned deterministic `UUIDv5` IDs.
    ///
    /// Parses, validates, and stages every file write before committing any record; if any step
    /// fails, staged temp files are removed and already-renamed targets are rolled back so the
    /// store and event log remain untouched.
    #[allow(
        clippy::needless_pass_by_value,
        clippy::too_many_lines,
        clippy::too_many_arguments
    )]
    pub fn import_bundle(
        &mut self,
        default_vault_id: VaultId,
        writable_vaults: &BTreeSet<VaultId>,
        mind: &MindScope,
        bundle: &str,
        written_by: &str,
        audience: RecordAudience,
        classification: DataClassification,
    ) -> Result<(Vec<StoredMemory>, Vec<MemoryRollback>), StoreError> {
        use std::fs::{File, OpenOptions};
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        struct StagedWrite {
            target: PathBuf,
            tmp: PathBuf,
            prev_backup: Option<PathBuf>,
        }

        const LEN_PREFIX: &str = "<!-- engram-len:";
        const LEN_SUFFIX: &str = " -->\n";
        const LEGACY_DELIM: &str = "\n<!-- engram-record-boundary-v1 -->\n";

        let is_length_prefixed = bundle.trim_start().starts_with(LEN_PREFIX);
        let chunks: Vec<&str> = if is_length_prefixed {
            let mut rest = bundle;
            let mut parsed_chunks = Vec::new();
            while !rest.is_empty() {
                if rest.trim().is_empty() {
                    break;
                }
                let after_prefix = rest.strip_prefix(LEN_PREFIX).ok_or_else(|| {
                    StoreError::new(
                        ErrorCode::Malformed,
                        "expected length-prefixed bundle header",
                    )
                })?;
                let (len_str, after_header) =
                    after_prefix.split_once(LEN_SUFFIX).ok_or_else(|| {
                        StoreError::new(ErrorCode::Malformed, "malformed bundle length header")
                    })?;
                let len: usize = len_str.parse().map_err(|_| {
                    StoreError::new(ErrorCode::Malformed, "invalid bundle record length")
                })?;
                if after_header.len() < len || !after_header.is_char_boundary(len) {
                    return Err(StoreError::new(
                        ErrorCode::Malformed,
                        "truncated length-prefixed bundle record",
                    ));
                }
                let (rec, tail) = after_header.split_at(len);
                parsed_chunks.push(rec);
                rest = tail;
            }
            parsed_chunks
        } else if bundle.contains(LEGACY_DELIM) {
            bundle.split(LEGACY_DELIM).collect()
        } else {
            vec![bundle]
        };

        let m_hash = mind_hash(mind);
        let mut pending: Vec<StoredMemory> = Vec::with_capacity(chunks.len());
        let mut batch_vaults: BTreeMap<MemoryId, VaultId> = BTreeMap::new();
        let mut batch_revs: BTreeMap<(MemoryId, u64), String> = BTreeMap::new();
        let mut batch_seen: BTreeMap<MemoryId, usize> = BTreeMap::new();
        for chunk in chunks {
            let mut mem = if is_length_prefixed {
                if chunk.is_empty() {
                    continue;
                }
                StoredMemory::parse_markdown(chunk)?
            } else {
                let trimmed = chunk.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.starts_with("+++\n") {
                    StoredMemory::parse_markdown(trimmed)?
                } else {
                    let id_key = format!("import:{default_vault_id}:{m_hash}:{trimmed}");
                    let id = MemoryId::from_uuid(Uuid::new_v5(
                        &IMPORT_NOTE_NAMESPACE,
                        id_key.as_bytes(),
                    ));
                    StoredMemory {
                        meta: MemoryFrontMatter {
                            id,
                            vault_id: default_vault_id,
                            kind: MemoryKind::Fact,
                            mind: mind.clone(),
                            source_type: "import".to_owned(),
                            source_trust: "t2_agent".to_owned(),
                            written_by: written_by.to_owned(),
                            pinned: false,
                            superseded_by: None,
                            supersedes: None,
                            change_note: None,
                            valid_to: None,
                            use_count: 0,
                            last_used_day: None,
                            recorded_active_day: 0,
                            last_used_active_day: 0,
                            successes: 0,
                            failures: 0,
                            salience: 0.5,
                            stability_days: default_stability(),
                            outcome_salience_set: false,
                            gist: None,
                            recorded_at: now_timestamp(),
                            revision: 1,
                            status: Some(RecordStatus::Active),
                            audience: Some(audience.clone()),
                            classification,
                            integrity_tier: IntegrityTier::T2Agent,
                            sensitive_tags: BTreeSet::new(),
                            channel_id: None,
                            subject_ids: Vec::new(),
                            cues: MemoryCues::default(),
                            outcome_signals: Vec::new(),
                            triggers: Vec::new(),
                            source_refs: Vec::new(),
                            derived_from: Vec::new(),
                            declassified_by: None,
                            payload: BTreeMap::new(),
                        },
                        content: trimmed.to_owned(),
                    }
                }
            };
            let target_vault = if let Some(existing) = self.find_by_id(mem.meta.id) {
                if &existing.meta.mind != mind {
                    return Err(StoreError::new(
                        ErrorCode::Forbidden,
                        "cannot reassign existing memory record across minds",
                    ));
                }
                if !writable_vaults.contains(&existing.meta.vault_id) {
                    return Err(StoreError::new(
                        ErrorCode::Forbidden,
                        "cannot overwrite existing memory in unwritable vault",
                    ));
                }
                existing.meta.vault_id
            } else if let Some(prev_vault) = batch_vaults.get(&mem.meta.id) {
                *prev_vault
            } else {
                default_vault_id
            };
            batch_vaults.insert(mem.meta.id, target_vault);
            mem.meta.vault_id = target_vault;
            mem.meta.mind = mind.clone();
            if mem.meta.audience.is_none() {
                mem.meta.audience = Some(audience.clone());
            }
            if let Some(prev_content) = batch_revs.get(&(mem.meta.id, mem.meta.revision)) {
                if prev_content != &mem.content {
                    return Err(StoreError::new(
                        ErrorCode::RevisionConflict,
                        format!(
                            "conflicting duplicate memory {} at revision {} in import batch",
                            mem.meta.id, mem.meta.revision
                        ),
                    ));
                }
                continue;
            }
            batch_revs.insert((mem.meta.id, mem.meta.revision), mem.content.clone());
            if let Some(&prev_idx) = batch_seen.get(&mem.meta.id) {
                if mem.meta.revision > pending[prev_idx].meta.revision {
                    pending[prev_idx] = mem;
                }
            } else {
                batch_seen.insert(mem.meta.id, pending.len());
                pending.push(mem);
            }
        }

        // Stage all serialized files before renaming any into place.
        let mut staged: Vec<StagedWrite> = Vec::with_capacity(pending.len());
        let stage_res: Result<(), StoreError> = (|| {
            for mem in &pending {
                let md = mem.to_markdown()?;
                let target = self.memory_path(mem.meta.vault_id, mem.meta.id);
                if target.is_dir() {
                    return Err(StoreError::new(
                        ErrorCode::Internal,
                        format!("destination {} is a directory", target.display()),
                    ));
                }
                let parent = target.parent().ok_or_else(|| {
                    StoreError::new(ErrorCode::Internal, "target path has no parent")
                })?;
                fs::create_dir_all(parent)
                    .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
                let file_name = target
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("memory");
                let tmp = parent.join(format!(".{file_name}.{}.tmp", Uuid::now_v7()));
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)
                    .map_err(|e| {
                        StoreError::new(ErrorCode::Internal, format!("create staged tmp: {e}"))
                    })?;
                if let Err(e) = f.write_all(md.as_bytes()).and_then(|()| f.sync_all()) {
                    let _ = fs::remove_file(&tmp);
                    return Err(StoreError::new(
                        ErrorCode::Internal,
                        format!("write staged tmp: {e}"),
                    ));
                }
                staged.push(StagedWrite {
                    target,
                    tmp,
                    prev_backup: None,
                });
            }
            Ok(())
        })();
        if let Err(err) = stage_res {
            for s in staged {
                let _ = fs::remove_file(&s.tmp);
            }
            return Err(err);
        }

        // Commit staged renames with full rollback on any error.
        for i in 0..staged.len() {
            if staged[i].target.is_file()
                && let Some(parent) = staged[i].target.parent()
            {
                let bak = parent.join(format!(".rollback.{}.bak", Uuid::now_v7()));
                if let Err(e) = fs::rename(&staged[i].target, &bak) {
                    for prev_item in staged[..i].iter().rev() {
                        if let Some(prev) = &prev_item.prev_backup {
                            let _ = fs::rename(prev, &prev_item.target);
                        } else {
                            let _ = fs::remove_file(&prev_item.target);
                        }
                    }
                    for s in &staged[i..] {
                        let _ = fs::remove_file(&s.tmp);
                    }
                    return Err(StoreError::new(
                        ErrorCode::Internal,
                        format!("backup existing target before import rename: {e}"),
                    ));
                }
                staged[i].prev_backup = Some(bak);
            }
            if let Err(e) = fs::rename(&staged[i].tmp, &staged[i].target) {
                if let Some(prev) = staged[i].prev_backup.take() {
                    let _ = fs::rename(prev, &staged[i].target);
                }
                for prev_item in staged[..i].iter().rev() {
                    if let Some(prev) = &prev_item.prev_backup {
                        let _ = fs::rename(prev, &prev_item.target);
                    } else {
                        let _ = fs::remove_file(&prev_item.target);
                    }
                }
                for s in &staged[i..] {
                    let _ = fs::remove_file(&s.tmp);
                }
                return Err(StoreError::new(
                    ErrorCode::Internal,
                    format!("rename tmp: {e}"),
                ));
            }
        }

        let mut synced_dirs = BTreeSet::new();
        for s in staged {
            if let Some(bak) = s.prev_backup {
                let _ = fs::remove_file(bak);
            }
            if let Some(parent) = s.target.parent()
                && synced_dirs.insert(parent.to_path_buf())
                && let Ok(dir) = File::open(parent)
            {
                let _ = dir.sync_all();
            }
        }

        let mut prev_states = Vec::with_capacity(pending.len());
        for mem in &pending {
            let prev = self
                .memories
                .insert((mem.meta.vault_id, mem.meta.id), mem.clone());
            prev_states.push((mem.meta.vault_id, mem.meta.id, prev));
        }
        Ok((pending, prev_states))
    }
}
