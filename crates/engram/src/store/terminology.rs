//! Glass-box typed terminology collection store (`SOMA-SPEC-TERMINOLOGY`, ADR-0011).
//!
//! Stores human-editable Markdown files with `+++` TOML frontmatter inside eligible Vaults:
//! - `workspace_docs`: `<data_dir>/workspaces/<workspace_id>/terminology/<term_id>.md`
//! - `shared_mind`: `<data_dir>/vaults/<vault_id>/terminology/<term_id>.md`
//! - `mounted_dir`: any `.md` under `<mount_root>` declaring `kind = "terminology"`
//! - `agent_mind`: strictly excluded from shared glossary resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use synapse::engram::{
    DataClassification, DeclassificationRecord, GlossaryTier, IntegrityTier, RecordAudience,
    SourceRef, TermConflictDiagnostic, TermMatchKind, TermProvenance, TermRecord, TermStatus,
    TermSummary, VaultId, VaultKind, VaultPerm,
};
use synapse::error::ErrorCode;
use synapse::ids::{MemoryId, RelativeDocPath, TermId, Timestamp, WorkspaceId};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

use crate::authz::{
    EffectiveScope, RecordAuthMeta, RecordStatus, admit_candidate_for_review, admit_record,
};
use crate::config::{EngramConfig, VaultConfig};
use crate::store::docs::open_confined_mount_path;
use crate::store::{StoreError, write_atomic_0600};
use crate::time::{now_timestamp, system_time_to_timestamp};

/// `UUIDv5` namespace for deterministic `TermId` derivation on hand-authored `mounted_dir` files.
const MOUNTED_TERM_NAMESPACE: Uuid = Uuid::from_bytes([
    0x7c, 0x19, 0x4b, 0x2e, 0x91, 0x3a, 0x4f, 0x80, 0xaa, 0x12, 0x5d, 0x6e, 0x7f, 0x88, 0x99, 0x01,
]);

/// Maximum Unicode scalar values for `term` and each `alias`.
pub const MAX_TERM_CHARS: usize = 128;
/// Maximum Unicode scalar values for `definition`.
pub const MAX_DEFINITION_CHARS: usize = 2_000;
/// Maximum aliases per terminology entry.
pub const MAX_ALIASES: usize = 32;
/// Maximum usage examples per terminology entry.
pub const MAX_EXAMPLES: usize = 16;
/// Maximum `see_also` references per terminology entry.
pub const MAX_SEE_ALSO: usize = 32;

/// Stored terminology entry combining wire record with internal authz/audit metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTerm {
    pub record: TermRecord,
    pub vault_slug: String,
    pub vault_kind: VaultKind,
    pub glossary_tier: GlossaryTier,
    pub glossary_priority: u16,
    pub workspace_id: Option<WorkspaceId>,
    /// Vault-relative path (e.g. `terminology/<id>.md` or `<subdir>/<file>.md`).
    pub location: String,
    pub integrity_tier: IntegrityTier,
    pub recorded_at: Timestamp,
    pub source_refs: Vec<SourceRef>,
    pub declassified_by: Option<DeclassificationRecord>,
}

impl StoredTerm {
    /// Builds [`RecordAuthMeta`] for 4-stage pre-resolution admission (`admit_record` /
    /// `admit_candidate_for_review`).
    pub fn auth_meta(&self) -> RecordAuthMeta {
        let status = match self.record.status {
            TermStatus::Active => RecordStatus::Active,
            TermStatus::Candidate => RecordStatus::Candidate,
            TermStatus::Superseded => RecordStatus::Superseded,
            TermStatus::Forgotten => RecordStatus::Forgotten,
        };
        RecordAuthMeta {
            vault_id: self.record.vault_id,
            record_id: MemoryId::from_uuid(self.record.id.as_uuid()),
            status,
            audience: self.record.audience.clone(),
            classification: self.record.classification,
            source_refs: self.source_refs.clone(),
            derived_from: Vec::new(),
        }
    }

    /// Builds a [`TermProvenance`] record for this entry and match surface.
    pub fn provenance(
        &self,
        matched_on: TermMatchKind,
        matched_surface: String,
        effective_perms: BTreeSet<VaultPerm>,
    ) -> TermProvenance {
        TermProvenance {
            vault_id: self.record.vault_id,
            vault_slug: self.vault_slug.clone(),
            vault_kind: self.vault_kind,
            glossary_tier: self.glossary_tier,
            glossary_priority: self.glossary_priority,
            matched_on,
            matched_surface,
            location: self.location.clone(),
            classification: self.record.classification,
            effective_perms: effective_perms.into_iter().collect(),
            revision: self.record.revision,
            updated_at: self.record.updated_at.clone(),
            updated_by: self.record.updated_by.clone(),
        }
    }
}

/// On-disk `+++` TOML frontmatter schema (`deny_unknown_fields` rejects typos like `clasification`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TermFrontMatter {
    kind: String,
    #[serde(default)]
    id: Option<TermId>,
    #[serde(default)]
    vault_id: Option<VaultId>,
    term: String,
    #[serde(default)]
    aliases: Vec<String>,
    definition: String,
    #[serde(default)]
    examples: Vec<String>,
    #[serde(default)]
    see_also: Vec<String>,
    #[serde(default)]
    case_sensitive: bool,
    #[serde(default)]
    acronym: Option<bool>,
    #[serde(default)]
    status: Option<TermStatus>,
    #[serde(default)]
    classification: Option<DataClassification>,
    #[serde(default)]
    audience: Option<RecordAudience>,
    #[serde(default)]
    integrity_tier: Option<IntegrityTier>,
    #[serde(default)]
    revision: Option<u64>,
    #[serde(default)]
    recorded_at: Option<Timestamp>,
    #[serde(default)]
    updated_at: Option<Timestamp>,
    #[serde(default)]
    written_by: Option<String>,
    #[serde(default)]
    source_refs: Vec<SourceRef>,
    #[serde(default)]
    declassified_by: Option<DeclassificationRecord>,
}

/// Returns a deterministic `UUIDv5` `TermId` for a hand-authored `mounted_dir` terminology file.
pub fn mounted_term_id(vault_id: VaultId, relative_path: &str) -> TermId {
    let mut key = Vec::with_capacity(16 + relative_path.len());
    key.extend_from_slice(vault_id.as_uuid().as_bytes());
    key.extend_from_slice(relative_path.as_bytes());
    TermId::from_uuid(Uuid::new_v5(&MOUNTED_TERM_NAMESPACE, &key))
}

/// Normalizes a terminology key per `SOMA-SPEC-TERMINOLOGY` §2.3:
/// 1. Rejects control and NUL characters.
/// 2. Applies Unicode NFKC normalization.
/// 3. Trims leading/trailing whitespace and collapses contiguous whitespace to `' '`.
/// 4. Applies `.to_lowercase()` unless `case_sensitive == true`.
/// 5. Rejects empty results.
pub fn norm_term_key(raw: &str, case_sensitive: bool) -> Result<String, StoreError> {
    if raw.chars().any(char::is_control) {
        return Err(StoreError::new(
            ErrorCode::Malformed,
            "term key must not contain control or NUL characters",
        ));
    }
    let nfkc: String = raw.nfkc().collect();
    let mut collapsed = String::with_capacity(nfkc.len());
    let mut in_ws = false;
    for ch in nfkc.chars() {
        if ch.is_whitespace() {
            if !collapsed.is_empty() {
                in_ws = true;
            }
        } else {
            if in_ws {
                collapsed.push(' ');
                in_ws = false;
            }
            collapsed.push(ch);
        }
    }
    let out = if case_sensitive {
        collapsed
    } else {
        collapsed.to_lowercase()
    };
    if out.is_empty() {
        return Err(StoreError::new(
            ErrorCode::Malformed,
            "normalized term key must not be empty",
        ));
    }
    Ok(out)
}

/// Infers `acronym = true` when omitted and `term` is `2..=10` ASCII uppercase letters.
pub fn infer_acronym(term: &str) -> bool {
    let trimmed = term.trim();
    (2..=10).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_uppercase())
}

/// Fast check used by `DocStore::read_mounted_docs` to skip terminology files.
pub fn is_terminology_markdown(raw: &str) -> bool {
    let Some((toml_part, _)) = split_toml_frontmatter(raw) else {
        return false;
    };
    toml::from_str::<toml::Value>(toml_part)
        .ok()
        .and_then(|v| {
            v.get("kind")
                .and_then(toml::Value::as_str)
                .map(|k| k == "terminology")
        })
        .unwrap_or(false)
}

fn split_toml_frontmatter(raw: &str) -> Option<(&str, &str)> {
    let rest = raw
        .strip_prefix("+++\n")
        .or_else(|| raw.strip_prefix("+++\r\n"))?;
    let end_idx = rest.find("\n+++")?;
    let fm = &rest[..end_idx];
    let after = &rest[end_idx + 4..];
    let body = after
        .strip_prefix('\n')
        .or_else(|| after.strip_prefix("\r\n"))
        .unwrap_or(after);
    Some((fm, body))
}

fn validate_term_fields(
    term: &str,
    definition: &str,
    aliases: &[String],
    examples: &[String],
    see_also: &[String],
    case_sensitive: bool,
) -> Result<String, StoreError> {
    let term_len = term.chars().count();
    if term_len == 0 || term_len > MAX_TERM_CHARS {
        return Err(StoreError::new(
            ErrorCode::Malformed,
            format!("term length must be in 1..={MAX_TERM_CHARS} characters"),
        ));
    }
    let term_key = norm_term_key(term, case_sensitive)?;

    let def_len = definition.chars().count();
    if def_len == 0 || def_len > MAX_DEFINITION_CHARS || definition.contains('\0') {
        return Err(StoreError::new(
            ErrorCode::Malformed,
            format!("definition length must be in 1..={MAX_DEFINITION_CHARS} chars without NUL"),
        ));
    }
    if aliases.len() > MAX_ALIASES {
        return Err(StoreError::new(
            ErrorCode::Malformed,
            format!("aliases count exceeds maximum {MAX_ALIASES}"),
        ));
    }
    if examples.len() > MAX_EXAMPLES {
        return Err(StoreError::new(
            ErrorCode::Malformed,
            format!("examples count exceeds maximum {MAX_EXAMPLES}"),
        ));
    }
    if see_also.len() > MAX_SEE_ALSO {
        return Err(StoreError::new(
            ErrorCode::Malformed,
            format!("see_also count exceeds maximum {MAX_SEE_ALSO}"),
        ));
    }

    let mut seen_keys = BTreeSet::new();
    seen_keys.insert(term_key.clone());
    for alias in aliases {
        let len = alias.chars().count();
        if len == 0 || len > MAX_TERM_CHARS {
            return Err(StoreError::new(
                ErrorCode::Malformed,
                format!("alias length must be in 1..={MAX_TERM_CHARS} characters"),
            ));
        }
        let akey = norm_term_key(alias, case_sensitive)?;
        if !seen_keys.insert(akey) {
            return Err(StoreError::new(
                ErrorCode::Malformed,
                format!("duplicate alias key for term '{term}'"),
            ));
        }
    }
    Ok(term_key)
}

fn format_term_markdown(entry: &StoredTerm) -> Result<String, StoreError> {
    let fm = TermFrontMatter {
        kind: "terminology".to_owned(),
        id: Some(entry.record.id),
        vault_id: Some(entry.record.vault_id),
        term: entry.record.term.clone(),
        aliases: entry.record.aliases.clone(),
        definition: entry.record.definition.clone(),
        examples: entry.record.examples.clone(),
        see_also: entry.record.see_also.clone(),
        case_sensitive: entry.record.case_sensitive,
        acronym: Some(entry.record.acronym),
        status: Some(entry.record.status),
        classification: Some(entry.record.classification),
        audience: Some(entry.record.audience.clone()),
        integrity_tier: Some(entry.integrity_tier),
        revision: Some(entry.record.revision),
        recorded_at: Some(entry.recorded_at.clone()),
        updated_at: Some(entry.record.updated_at.clone()),
        written_by: Some(entry.record.updated_by.clone()),
        source_refs: entry.source_refs.clone(),
        declassified_by: entry.declassified_by.clone(),
    };
    let fm_toml = toml::to_string(&fm).map_err(|e| {
        StoreError::new(
            ErrorCode::Internal,
            format!("failed to serialize term frontmatter: {e}"),
        )
    })?;
    let mut out = String::new();
    out.push_str("+++\n");
    out.push_str(&fm_toml);
    out.push_str("+++");
    if let Some(body) = &entry.record.markdown_body
        && !body.is_empty()
    {
        out.push_str("\n\n");
        out.push_str(body);
    }
    out.push('\n');
    Ok(out)
}

fn parse_term_markdown(
    raw: &str,
    vault_slug: &str,
    vcfg: &VaultConfig,
    tier: GlossaryTier,
    location: &str,
    fallback_time: Timestamp,
    is_mounted: bool,
) -> Result<StoredTerm, StoreError> {
    let (fm_str, body_raw) = split_toml_frontmatter(raw)
        .ok_or_else(|| StoreError::new(ErrorCode::Malformed, "missing +++ TOML frontmatter"))?;
    let fm: TermFrontMatter = toml::from_str(fm_str).map_err(|e| {
        StoreError::new(
            ErrorCode::Malformed,
            format!("invalid terminology frontmatter: {e}"),
        )
    })?;
    if fm.kind != "terminology" {
        return Err(StoreError::new(
            ErrorCode::Malformed,
            "frontmatter kind must equal \"terminology\"",
        ));
    }
    if let Some(vid) = fm.vault_id
        && vid != vcfg.id
    {
        return Err(StoreError::new(
            ErrorCode::ScopeMismatch,
            "terminology vault_id does not match owning vault",
        ));
    }
    let _ = validate_term_fields(
        &fm.term,
        &fm.definition,
        &fm.aliases,
        &fm.examples,
        &fm.see_also,
        fm.case_sensitive,
    )?;

    let id = fm.id.unwrap_or_else(|| mounted_term_id(vcfg.id, location));
    let body_trimmed = body_raw.trim_matches(['\r', '\n']);
    let markdown_body = if body_trimmed.is_empty() {
        None
    } else {
        Some(body_trimmed.to_owned())
    };
    let acronym = fm.acronym.unwrap_or_else(|| infer_acronym(&fm.term));
    let recorded_at = fm.recorded_at.unwrap_or_else(|| fallback_time.clone());
    let updated_at = fm.updated_at.unwrap_or(fallback_time);
    let updated_by = fm
        .written_by
        .unwrap_or_else(|| if is_mounted { "mount" } else { "unknown" }.to_owned());
    let integrity_tier = fm.integrity_tier.unwrap_or(if is_mounted {
        IntegrityTier::T1VerifiedHuman
    } else {
        IntegrityTier::T2Agent
    });
    let revision = fm.revision.unwrap_or(1).max(1);

    Ok(StoredTerm {
        record: TermRecord {
            id,
            vault_id: vcfg.id,
            term: fm.term,
            aliases: fm.aliases,
            definition: fm.definition,
            markdown_body,
            examples: fm.examples,
            see_also: fm.see_also,
            case_sensitive: fm.case_sensitive,
            acronym,
            status: fm.status.unwrap_or(TermStatus::Active),
            classification: fm.classification.unwrap_or(DataClassification::Internal),
            audience: fm.audience.unwrap_or(RecordAudience::VaultDefault),
            revision,
            updated_at,
            updated_by,
            provenance: None,
        },
        vault_slug: vault_slug.to_owned(),
        vault_kind: vcfg.kind,
        glossary_tier: tier,
        glossary_priority: vcfg.glossary_priority,
        workspace_id: vcfg.workspace_id,
        location: location.to_owned(),
        integrity_tier,
        recorded_at,
        source_refs: fm.source_refs,
        declassified_by: fm.declassified_by,
    })
}

fn slugify_term(term: &str) -> String {
    let mut out = String::with_capacity(term.len().min(48));
    let mut prev_dash = false;
    for ch in term.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "term".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn walk_dir_no_symlinks_before(
    root: &Path,
    prefix: &str,
    out: &mut Vec<String>,
    deadline: Option<Instant>,
) -> bool {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return false;
    }
    let dir = if prefix.is_empty() {
        root.to_path_buf()
    } else {
        root.join(prefix)
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return true;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return false;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if ft.is_dir() {
            if !walk_dir_no_symlinks_before(root, &rel, out, deadline) {
                return false;
            }
        } else if ft.is_file() {
            out.push(rel);
        }
    }
    true
}

/// Ranking key for deterministic cross-Vault precedence resolution (`SOMA-SPEC-TERMINOLOGY` §3.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrecedenceKey {
    pub tier_rank: u8,
    /// Inverted so higher `glossary_priority` sorts first under `Ord::min`.
    pub inv_priority: u16,
    pub match_kind_rank: u8,
    pub vault_slug: String,
    pub vault_id: VaultId,
    pub term_id: TermId,
}

impl PrecedenceKey {
    pub fn from_match(term: &StoredTerm, match_kind: TermMatchKind) -> Self {
        Self {
            tier_rank: term.glossary_tier.rank(),
            inv_priority: u16::MAX.saturating_sub(term.glossary_priority),
            match_kind_rank: match_kind.rank(),
            vault_slug: term.vault_slug.clone(),
            vault_id: term.record.vault_id,
            term_id: term.record.id,
        }
    }
}

/// Result of resolving a single normalized term across admitted Vaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTerm {
    pub effective: TermRecord,
    pub shadowed: Vec<TermSummary>,
}

/// Input parameters for [`TerminologyStore::upsert_term`].
#[derive(Debug, Clone)]
pub struct UpsertTermInput<'a> {
    pub vault_id: VaultId,
    pub term_id: Option<TermId>,
    pub base_revision: Option<u64>,
    pub term: &'a str,
    pub aliases: Option<&'a [String]>,
    pub definition: &'a str,
    pub markdown_body: Option<&'a str>,
    pub examples: Option<&'a [String]>,
    pub see_also: Option<&'a [String]>,
    pub case_sensitive: Option<bool>,
    pub acronym: Option<bool>,
    pub classification: Option<DataClassification>,
    pub audience: Option<&'a RecordAudience>,
    pub status: TermStatus,
    pub integrity_tier: IntegrityTier,
    pub written_by: &'a str,
    pub declassified_by: Option<DeclassificationRecord>,
}

/// Managed directory path for a Vault's terminology collection.
pub fn managed_terminology_dir(data_dir: &Path, vcfg: &VaultConfig) -> Option<PathBuf> {
    match vcfg.kind {
        VaultKind::WorkspaceDocs => vcfg.workspace_id.map(|ws| {
            data_dir
                .join("workspaces")
                .join(ws.to_string())
                .join("terminology")
        }),
        VaultKind::SharedMind => Some(
            data_dir
                .join("vaults")
                .join(vcfg.id.to_string())
                .join("terminology"),
        ),
        VaultKind::MountedDir | VaultKind::AgentMind => None,
    }
}

/// Stateless filesystem-backed terminology store reading directly from the Markdown SSOT.
#[derive(Debug, Clone)]
pub struct TerminologyStore {
    data_dir: PathBuf,
}

impl TerminologyStore {
    /// Creates a store rooted at `data_dir`.
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    /// Validates managed terminology files inside a staged restore directory.
    pub fn validate_dir(data_dir: &Path) -> Result<(), StoreError> {
        for base in [data_dir.join("workspaces"), data_dir.join("vaults")] {
            let Ok(rd) = fs::read_dir(&base) else {
                continue;
            };
            for owner_entry in rd.flatten() {
                let term_dir = owner_entry.path().join("terminology");
                let Ok(term_rd) = fs::read_dir(&term_dir) else {
                    continue;
                };
                for file_entry in term_rd.flatten() {
                    let path = file_entry.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("md") {
                        continue;
                    }
                    let raw = fs::read_to_string(&path).map_err(|e| {
                        StoreError::new(
                            ErrorCode::Malformed,
                            format!("failed to read {}: {e}", path.display()),
                        )
                    })?;
                    let (fm_str, _) = split_toml_frontmatter(&raw).ok_or_else(|| {
                        StoreError::new(
                            ErrorCode::Malformed,
                            format!("missing frontmatter in {}", path.display()),
                        )
                    })?;
                    let fm: TermFrontMatter = toml::from_str(fm_str).map_err(|e| {
                        StoreError::new(
                            ErrorCode::Malformed,
                            format!("invalid frontmatter in {}: {e}", path.display()),
                        )
                    })?;
                    if fm.kind != "terminology" {
                        return Err(StoreError::new(
                            ErrorCode::Malformed,
                            format!("unexpected kind in {}", path.display()),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Loads all valid terminology entries for a single eligible Vault.
    pub fn load_vault_terms(
        &self,
        cfg: &EngramConfig,
        vault_slug: &str,
        vcfg: &VaultConfig,
    ) -> Vec<StoredTerm> {
        self.load_vault_terms_before(cfg, vault_slug, vcfg, None).0
    }

    /// Loads valid terminology entries for a single eligible Vault, stopping early if
    /// `deadline` is reached. Returns `(entries, timed_out)`.
    #[allow(clippy::too_many_lines)]
    pub fn load_vault_terms_before(
        &self,
        cfg: &EngramConfig,
        vault_slug: &str,
        vcfg: &VaultConfig,
        deadline: Option<Instant>,
    ) -> (Vec<StoredTerm>, bool) {
        let Some(tier) = vcfg.effective_glossary_tier(cfg.mode) else {
            return (Vec::new(), false);
        };
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return (Vec::new(), true);
        }
        match vcfg.kind {
            VaultKind::AgentMind => (Vec::new(), false),
            VaultKind::WorkspaceDocs | VaultKind::SharedMind => {
                let Some(dir) = managed_terminology_dir(&self.data_dir, vcfg) else {
                    return (Vec::new(), false);
                };
                let Ok(rd) = fs::read_dir(&dir) else {
                    return (Vec::new(), false);
                };
                let mut entries: Vec<_> = rd.flatten().collect();
                entries.sort_by_key(std::fs::DirEntry::file_name);
                let mut out = Vec::new();
                for entry in entries {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return (out, true);
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() || !ft.is_file() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !Path::new(&name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                    {
                        continue;
                    }
                    let Ok(raw) = fs::read_to_string(entry.path()) else {
                        continue;
                    };
                    let fallback = entry
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .map_or_else(now_timestamp, system_time_to_timestamp);
                    let location = format!("terminology/{name}");
                    if let Ok(parsed) = parse_term_markdown(
                        &raw, vault_slug, vcfg, tier, &location, fallback, false,
                    ) {
                        out.push(parsed);
                    }
                }
                (out, false)
            }
            VaultKind::MountedDir => {
                let Some(root) = vcfg.path.as_ref() else {
                    return (Vec::new(), false);
                };
                let mut rel_paths = Vec::new();
                if !walk_dir_no_symlinks_before(root, "", &mut rel_paths, deadline) {
                    return (Vec::new(), true);
                }
                let mut out = Vec::new();
                for rel_str in rel_paths {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return (out, true);
                    }
                    if !Path::new(&rel_str)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                    {
                        continue;
                    }
                    let Ok(rel) = RelativeDocPath::parse(&rel_str) else {
                        continue;
                    };
                    let Ok(mut file) =
                        open_confined_mount_path(root, &rel, vcfg.read_only, false, false)
                    else {
                        continue;
                    };
                    let mut prefix = [0u8; 4];
                    let Ok(pn) = file.read(&mut prefix) else {
                        continue;
                    };
                    if pn < 4 || (&prefix != b"+++\n" && &prefix != b"+++\r") {
                        continue;
                    }
                    if file.seek(std::io::SeekFrom::Start(0)).is_err() {
                        continue;
                    }
                    let mut raw = String::new();
                    if file.read_to_string(&mut raw).is_err() {
                        continue;
                    }
                    if !is_terminology_markdown(&raw) {
                        continue;
                    }
                    let fallback = file
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .map_or_else(now_timestamp, system_time_to_timestamp);
                    if let Ok(parsed) = parse_term_markdown(
                        &raw,
                        vault_slug,
                        vcfg,
                        tier,
                        rel.as_str(),
                        fallback,
                        true,
                    ) {
                        out.push(parsed);
                    }
                }
                (out, false)
            }
        }
    }

    /// Resolves the on-disk file path for a stored terminology entry.
    pub fn term_file_path(&self, vcfg: &VaultConfig, location: &str) -> Option<PathBuf> {
        match vcfg.kind {
            VaultKind::WorkspaceDocs | VaultKind::SharedMind => {
                let dir = managed_terminology_dir(&self.data_dir, vcfg)?;
                let name = Path::new(location).file_name()?;
                Some(dir.join(name))
            }
            VaultKind::MountedDir => vcfg.path.as_ref().map(|root| root.join(location)),
            VaultKind::AgentMind => None,
        }
    }

    /// Restores or deletes a terminology file when a subsequent ledger/event commit fails.
    pub fn rollback_term_file(&self, path: &Path, prev_bytes: Option<&[u8]>) {
        if let Some(bytes) = prev_bytes {
            let _ = write_atomic_0600(path, bytes);
        } else {
            let _ = fs::remove_file(path);
        }
    }

    /// Finds a single terminology entry by `(vault_id, term_id)` regardless of status.
    pub fn load_term_by_id(
        &self,
        cfg: &EngramConfig,
        vault_id: VaultId,
        term_id: TermId,
    ) -> Option<StoredTerm> {
        let (slug, vcfg) = cfg.vault_by_id(vault_id)?;
        self.load_vault_terms(cfg, slug, vcfg)
            .into_iter()
            .find(|t| t.record.id == term_id)
    }

    /// Resolves a term or alias across all **admitted** `Active` Vault entries using
    /// `SOMA-SPEC-TERMINOLOGY` §3.2 precedence.
    ///
    /// **AEL verifier (`INV-TERM-03`):** Runs 4-stage `admit_record` strictly before ranking
    /// or `shadowed` assembly so unadmitted Vaults never shadow or leak existence.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_effective_term<F>(
        &self,
        cfg: &EngramConfig,
        scope: &EffectiveScope,
        query_term: &str,
        workspace_id: Option<WorkspaceId>,
        include_shadowed: bool,
        resolve_source: &F,
    ) -> Result<ResolvedTerm, StoreError>
    where
        F: Fn(VaultId, MemoryId) -> Option<RecordAuthMeta>,
    {
        let q_exact = norm_term_key(query_term, true)?;
        let q_folded = norm_term_key(query_term, false)?;
        let effective_ws = workspace_id.or(scope.workspace_id);

        let mut matches: Vec<(PrecedenceKey, TermMatchKind, String, StoredTerm)> = Vec::new();
        for (slug, vcfg) in &cfg.vaults {
            if vcfg.kind == VaultKind::WorkspaceDocs
                && let Some(ws) = effective_ws
                && vcfg.workspace_id != Some(ws)
            {
                continue;
            }
            if !scope.has_vault_perms(vcfg.id, &[VaultPerm::Read]) {
                continue;
            }
            for entry in self.load_vault_terms(cfg, slug, vcfg) {
                if !admit_record(
                    scope,
                    &entry.auth_meta(),
                    &[VaultPerm::Read],
                    vcfg.max_classification,
                    resolve_source,
                ) {
                    continue;
                }
                let qk = if entry.record.case_sensitive {
                    &q_exact
                } else {
                    &q_folded
                };
                if let Ok(tk) = norm_term_key(&entry.record.term, entry.record.case_sensitive)
                    && tk == *qk
                {
                    let key = PrecedenceKey::from_match(&entry, TermMatchKind::Term);
                    let surface = entry.record.term.clone();
                    matches.push((key, TermMatchKind::Term, surface, entry));
                    continue;
                }
                for alias in &entry.record.aliases {
                    if let Ok(ak) = norm_term_key(alias, entry.record.case_sensitive)
                        && ak == *qk
                    {
                        let key = PrecedenceKey::from_match(&entry, TermMatchKind::Alias);
                        let surface = alias.clone();
                        matches.push((key, TermMatchKind::Alias, surface, entry));
                        break;
                    }
                }
            }
        }

        matches.sort_by(|a, b| a.0.cmp(&b.0));
        let mut iter = matches.into_iter();
        let Some((_, win_kind, win_surface, win_entry)) = iter.next() else {
            return Err(StoreError::new(ErrorCode::NotFound, "term not found"));
        };
        let win_perms = scope.perms_for(win_entry.record.vault_id);
        let win_prov = win_entry.provenance(win_kind, win_surface, win_perms);
        let mut effective = win_entry.record;
        effective.provenance = Some(win_prov);

        let shadowed = if include_shadowed {
            iter.map(|(_, kind, surface, entry)| {
                let perms = scope.perms_for(entry.record.vault_id);
                let prov = entry.provenance(kind, surface, perms);
                TermSummary::concise(&entry.record, prov)
            })
            .collect()
        } else {
            Vec::new()
        };

        Ok(ResolvedTerm {
            effective,
            shadowed,
        })
    }

    /// Exact `(vault_id, term_id)` lookup requiring `status == Active` and `admit_record`.
    pub fn lookup_exact<F>(
        &self,
        cfg: &EngramConfig,
        scope: &EffectiveScope,
        vault_id: VaultId,
        term_id: TermId,
        resolve_source: &F,
    ) -> Result<TermRecord, StoreError>
    where
        F: Fn(VaultId, MemoryId) -> Option<RecordAuthMeta>,
    {
        let Some(entry) = self.load_term_by_id(cfg, vault_id, term_id) else {
            return Err(StoreError::new(ErrorCode::NotFound, "term not found"));
        };
        let Some((_, vcfg)) = cfg.vault_by_id(vault_id) else {
            return Err(StoreError::new(ErrorCode::NotFound, "term not found"));
        };
        if !admit_record(
            scope,
            &entry.auth_meta(),
            &[VaultPerm::Read],
            vcfg.max_classification,
            resolve_source,
        ) {
            return Err(StoreError::new(ErrorCode::NotFound, "term not found"));
        }
        let perms = scope.perms_for(entry.record.vault_id);
        let prov = entry.provenance(TermMatchKind::Term, entry.record.term.clone(), perms);
        let mut record = entry.record;
        record.provenance = Some(prov);
        Ok(record)
    }

    /// Lists admitted terminology entries and intra-Vault collision diagnostics.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn list_terminology<F>(
        &self,
        cfg: &EngramConfig,
        scope: &EffectiveScope,
        vault_id: Option<VaultId>,
        tier: Option<GlossaryTier>,
        workspace_id: Option<WorkspaceId>,
        query: Option<&str>,
        include_candidates: bool,
        cursor: Option<&str>,
        limit: u32,
        resolve_source: &F,
    ) -> (
        Vec<TermSummary>,
        Vec<TermConflictDiagnostic>,
        Option<String>,
    )
    where
        F: Fn(VaultId, MemoryId) -> Option<RecordAuthMeta>,
    {
        let q_lower = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);
        let mut items: Vec<(PrecedenceKey, TermSummary)> = Vec::new();
        let mut conflicts: Vec<TermConflictDiagnostic> = Vec::new();

        for (slug, vcfg) in &cfg.vaults {
            if let Some(vid) = vault_id
                && vcfg.id != vid
            {
                continue;
            }
            let Some(eff_tier) = vcfg.effective_glossary_tier(cfg.mode) else {
                continue;
            };
            if let Some(t) = tier
                && eff_tier != t
            {
                continue;
            }
            if let Some(ws) = workspace_id {
                if tier == Some(GlossaryTier::Workspace) {
                    if vcfg.workspace_id != Some(ws) {
                        continue;
                    }
                } else if vcfg.kind == VaultKind::WorkspaceDocs && vcfg.workspace_id != Some(ws) {
                    continue;
                }
            }
            if !scope.has_vault_perms(vcfg.id, &[VaultPerm::Read]) {
                continue;
            }

            let vault_terms = self.load_vault_terms(cfg, slug, vcfg);
            let mut active_key_map: BTreeMap<String, Vec<(TermId, String)>> = BTreeMap::new();

            for entry in vault_terms {
                let meta = entry.auth_meta();
                let is_active_admitted = admit_record(
                    scope,
                    &meta,
                    &[VaultPerm::Read],
                    vcfg.max_classification,
                    resolve_source,
                );
                let is_candidate_admitted = !is_active_admitted
                    && include_candidates
                    && admit_candidate_for_review(cfg, scope, &meta, 0, resolve_source);

                if !is_active_admitted && !is_candidate_admitted {
                    continue;
                }

                // Track intra-Vault active key collisions strictly over admitted active entries.
                if is_active_admitted {
                    if let Ok(tk) = norm_term_key(&entry.record.term, entry.record.case_sensitive) {
                        active_key_map
                            .entry(tk)
                            .or_default()
                            .push((entry.record.id, entry.location.clone()));
                    }
                    for alias in &entry.record.aliases {
                        if let Ok(ak) = norm_term_key(alias, entry.record.case_sensitive) {
                            active_key_map
                                .entry(ak)
                                .or_default()
                                .push((entry.record.id, entry.location.clone()));
                        }
                    }
                }

                if let Some(ql) = &q_lower {
                    let hay_term = entry.record.term.to_lowercase();
                    let hay_def = entry.record.definition.to_lowercase();
                    let matches_q = hay_term.contains(ql)
                        || hay_def.contains(ql)
                        || entry
                            .record
                            .aliases
                            .iter()
                            .any(|a| a.to_lowercase().contains(ql));
                    if !matches_q {
                        continue;
                    }
                }

                let perms = scope.perms_for(entry.record.vault_id);
                let prov = entry.provenance(TermMatchKind::Term, entry.record.term.clone(), perms);
                let key = PrecedenceKey::from_match(&entry, TermMatchKind::Term);
                let summary = if is_candidate_admitted {
                    TermSummary::full_for_review(&entry.record, prov)
                } else {
                    TermSummary::concise(&entry.record, prov)
                };
                items.push((key, summary));
            }

            for (norm_key, hits) in active_key_map {
                let unique_ids: BTreeSet<TermId> = hits.iter().map(|(id, _)| *id).collect();
                if unique_ids.len() > 1 {
                    conflicts.push(TermConflictDiagnostic {
                        vault_id: vcfg.id,
                        vault_slug: slug.clone(),
                        normalized_key: norm_key.clone(),
                        term_ids: unique_ids.into_iter().collect(),
                        locations: hits.into_iter().map(|(_, loc)| loc).collect(),
                        message: format!(
                            "intra-vault terminology collision on normalized key '{norm_key}'"
                        ),
                    });
                }
            }
        }

        items.sort_by(|a, b| a.0.cmp(&b.0));
        let start = cursor
            .and_then(|c| c.parse::<usize>().ok())
            .unwrap_or(0)
            .min(items.len());
        let page_size = (limit as usize).clamp(1, 200);
        let end = start.saturating_add(page_size).min(items.len());
        let next_cursor = if end < items.len() {
            Some(end.to_string())
        } else {
            None
        };
        let page = items[start..end].iter().map(|(_, s)| s.clone()).collect();
        (page, conflicts, next_cursor)
    }

    /// Creates or updates a terminology entry with optimistic `base_revision` locking,
    /// unchanged-field preservation (`None` preserves existing value), and intra-Vault
    /// active key collision refusal.
    #[allow(clippy::too_many_lines)]
    pub fn upsert_term(
        &self,
        cfg: &EngramConfig,
        input: UpsertTermInput<'_>,
    ) -> Result<(StoredTerm, TermSummary), StoreError> {
        let Some((slug, vcfg)) = cfg.vault_by_id(input.vault_id) else {
            return Err(StoreError::new(ErrorCode::NotFound, "vault not found"));
        };
        let Some(tier) = vcfg.effective_glossary_tier(cfg.mode) else {
            return Err(StoreError::new(
                ErrorCode::Forbidden,
                "vault does not support shared terminology",
            ));
        };
        if vcfg.read_only {
            return Err(StoreError::new(
                ErrorCode::MountReadOnly,
                "target vault is read-only",
            ));
        }

        let existing_terms = self.load_vault_terms(cfg, slug, vcfg);
        let existing = if let Some(tid) = input.term_id {
            let Some(found) = existing_terms.iter().find(|t| t.record.id == tid).cloned() else {
                return Err(StoreError::new(ErrorCode::NotFound, "term not found"));
            };
            if input.base_revision != Some(found.record.revision) {
                return Err(StoreError::new(
                    ErrorCode::RevisionConflict,
                    format!(
                        "base_revision mismatch: expected {}, got {:?}",
                        found.record.revision, input.base_revision
                    ),
                ));
            }
            Some(found)
        } else {
            if input.base_revision.is_some() {
                return Err(StoreError::new(
                    ErrorCode::Malformed,
                    "base_revision must be omitted when creating a new term",
                ));
            }
            None
        };

        let now = now_timestamp();
        let (
            term_id,
            aliases,
            markdown_body,
            examples,
            see_also,
            case_sensitive,
            acronym,
            classification,
            audience,
            revision,
            recorded_at,
            source_refs,
            location,
        ) = if let Some(prev) = &existing {
            let case_sensitive = input.case_sensitive.unwrap_or(prev.record.case_sensitive);
            // SOMA-SPEC-TERMINOLOGY §5.2: omitted/null `acronym` preserves existing value on update.
            let acronym = input.acronym.unwrap_or(prev.record.acronym);
            (
                prev.record.id,
                input
                    .aliases
                    .map_or_else(|| prev.record.aliases.clone(), <[String]>::to_vec),
                input.markdown_body.map_or_else(
                    || prev.record.markdown_body.clone(),
                    |s| {
                        if s.is_empty() {
                            None
                        } else {
                            Some(s.to_owned())
                        }
                    },
                ),
                input
                    .examples
                    .map_or_else(|| prev.record.examples.clone(), <[String]>::to_vec),
                input
                    .see_also
                    .map_or_else(|| prev.record.see_also.clone(), <[String]>::to_vec),
                case_sensitive,
                acronym,
                input.classification.unwrap_or(prev.record.classification),
                input
                    .audience
                    .cloned()
                    .unwrap_or_else(|| prev.record.audience.clone()),
                prev.record.revision.saturating_add(1),
                prev.recorded_at.clone(),
                prev.source_refs.clone(),
                prev.location.clone(),
            )
        } else {
            let id = TermId::from_uuid(Uuid::now_v7());
            let loc = match vcfg.kind {
                VaultKind::MountedDir => {
                    let base = slugify_term(input.term);
                    let root = vcfg.path.as_ref().ok_or_else(|| {
                        StoreError::new(ErrorCode::Internal, "mounted_dir missing path")
                    })?;
                    let mut candidate = format!("terminology/{base}.md");
                    let mut n = 2usize;
                    while root.join(&candidate).exists() {
                        candidate = format!("terminology/{base}-{n}.md");
                        n += 1;
                    }
                    candidate
                }
                _ => format!("terminology/{id}.md"),
            };
            (
                id,
                input.aliases.map_or_else(Vec::new, <[String]>::to_vec),
                input.markdown_body.and_then(|s| {
                    if s.is_empty() {
                        None
                    } else {
                        Some(s.to_owned())
                    }
                }),
                input.examples.map_or_else(Vec::new, <[String]>::to_vec),
                input.see_also.map_or_else(Vec::new, <[String]>::to_vec),
                input.case_sensitive.unwrap_or(false),
                input.acronym.unwrap_or_else(|| infer_acronym(input.term)),
                input.classification.unwrap_or(DataClassification::Internal),
                input
                    .audience
                    .cloned()
                    .unwrap_or(RecordAudience::VaultDefault),
                1,
                now.clone(),
                Vec::new(),
                loc,
            )
        };

        let term_key = validate_term_fields(
            input.term,
            input.definition,
            &aliases,
            &examples,
            &see_also,
            case_sensitive,
        )?;

        // Reject intra-Vault active normalized-key collisions.
        if input.status == TermStatus::Active {
            let mut new_keys = BTreeSet::new();
            new_keys.insert(term_key);
            for alias in &aliases {
                new_keys.insert(norm_term_key(alias, case_sensitive)?);
            }
            for other in &existing_terms {
                if other.record.id == term_id || other.record.status != TermStatus::Active {
                    continue;
                }
                let ok = norm_term_key(&other.record.term, other.record.case_sensitive)?;
                if new_keys.contains(&ok) {
                    return Err(StoreError::new(
                        ErrorCode::RevisionConflict,
                        format!("active terminology collision on key '{ok}' in vault '{slug}'"),
                    ));
                }
                for oa in &other.record.aliases {
                    let oak = norm_term_key(oa, other.record.case_sensitive)?;
                    if new_keys.contains(&oak) {
                        return Err(StoreError::new(
                            ErrorCode::RevisionConflict,
                            format!(
                                "active terminology collision on alias '{oak}' in vault '{slug}'"
                            ),
                        ));
                    }
                }
            }
        }

        let stored = StoredTerm {
            record: TermRecord {
                id: term_id,
                vault_id: vcfg.id,
                term: input.term.to_owned(),
                aliases,
                definition: input.definition.to_owned(),
                markdown_body,
                examples,
                see_also,
                case_sensitive,
                acronym,
                status: input.status,
                classification,
                audience,
                revision,
                updated_at: now,
                updated_by: input.written_by.to_owned(),
                provenance: None,
            },
            vault_slug: slug.to_owned(),
            vault_kind: vcfg.kind,
            glossary_tier: tier,
            glossary_priority: vcfg.glossary_priority,
            workspace_id: vcfg.workspace_id,
            location: location.clone(),
            integrity_tier: input.integrity_tier,
            recorded_at,
            source_refs,
            declassified_by: input.declassified_by,
        };

        let bytes = format_term_markdown(&stored)?.into_bytes();

        match vcfg.kind {
            VaultKind::WorkspaceDocs | VaultKind::SharedMind => {
                let dir = managed_terminology_dir(&self.data_dir, vcfg).ok_or_else(|| {
                    StoreError::new(ErrorCode::Internal, "managed vault missing terminology dir")
                })?;
                let target = dir.join(format!("{term_id}.md"));
                write_atomic_0600(&target, &bytes)?;
            }
            VaultKind::MountedDir => {
                let root = vcfg.path.as_ref().ok_or_else(|| {
                    StoreError::new(ErrorCode::Internal, "mounted_dir missing path")
                })?;
                let rel = RelativeDocPath::parse(&location).map_err(|e| {
                    StoreError::new(ErrorCode::Malformed, format!("invalid term path: {e}"))
                })?;
                let mut file =
                    open_confined_mount_path(root, &rel, false, true, existing.is_none())?;
                if existing.is_some() {
                    let meta = file.metadata().map_err(|e| {
                        StoreError::new(ErrorCode::Internal, format!("stat failed: {e}"))
                    })?;
                    if meta.nlink() != 1 {
                        return Err(StoreError::new(
                            ErrorCode::Forbidden,
                            "refusing to write hardlinked mounted terminology file (nlink != 1)",
                        ));
                    }
                }
                file.set_len(0)
                    .and_then(|()| file.seek(std::io::SeekFrom::Start(0)))
                    .and_then(|_| file.write_all(&bytes))
                    .and_then(|()| file.sync_all())
                    .map_err(|e| {
                        StoreError::new(
                            ErrorCode::Internal,
                            format!("failed to write mounted terminology file: {e}"),
                        )
                    })?;
            }
            VaultKind::AgentMind => {
                return Err(StoreError::new(
                    ErrorCode::Forbidden,
                    "agent_mind vaults do not store shared terminology",
                ));
            }
        }

        let prov = stored.provenance(
            TermMatchKind::Term,
            stored.record.term.clone(),
            BTreeSet::from([VaultPerm::Read, VaultPerm::Write]),
        );
        let summary = TermSummary::concise(&stored.record, prov);
        Ok((stored, summary))
    }
}
