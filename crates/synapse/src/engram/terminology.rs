//! Shared terminology and context-aware glossary wire types (`SOMA-SPEC-TERMINOLOGY`, ADR-0011).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engram::authz::{DataClassification, RecordAudience, VaultId, VaultKind, VaultPerm};
use crate::ids::{TermId, Timestamp};

/// Default `glossary_priority` when omitted in `engram.toml` (higher wins within the same tier).
pub const DEFAULT_GLOSSARY_PRIORITY: u16 = 100;

/// Default page limit for `list_terminology`.
pub const DEFAULT_TERMINOLOGY_LIST_LIMIT: u32 = 50;

/// Terminology precedence tier ordered narrowest (`Workspace` = 1) to broadest (`Personal` = 4).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum GlossaryTier {
    /// Workspace-specific glossary (`rank 1`, highest precedence).
    Workspace,
    /// Organization or Circle glossary (`rank 2`).
    CircleOrg,
    /// Family or household glossary (`rank 3`).
    Family,
    /// Personal glossary (`rank 4`, lowest precedence).
    Personal,
}

impl GlossaryTier {
    /// Numeric precedence rank (`1` = narrowest/highest priority, `4` = broadest).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Workspace => 1,
            Self::CircleOrg => 2,
            Self::Family => 3,
            Self::Personal => 4,
        }
    }

    /// Lowercase wire string value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::CircleOrg => "circle_org",
            Self::Family => "family",
            Self::Personal => "personal",
        }
    }
}

/// Lifecycle status of a terminology entry.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TermStatus {
    /// Active entry eligible for `admit_record`, `lookup_term`, and `<terminology>` auto-priming.
    #[default]
    Active,
    /// Quarantined candidate visible only via review-only `admit_candidate_for_review`.
    Candidate,
    /// Superseded entry retained on disk for auditability.
    Superseded,
    /// Forgotten entry excluded from resolution and listing.
    Forgotten,
}

/// Whether a match hit the canonical `term` (`0`) or an `alias` (`1`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TermMatchKind {
    Term,
    Alias,
}

impl TermMatchKind {
    /// Numeric tie-break rank (`0` = canonical term, `1` = alias).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Term => 0,
            Self::Alias => 1,
        }
    }

    /// Lowercase wire string value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Term => "term",
            Self::Alias => "alias",
        }
    }
}

/// Explicit source-Vault provenance returned with every resolved terminology entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TermProvenance {
    pub vault_id: VaultId,
    pub vault_slug: String,
    pub vault_kind: VaultKind,
    pub glossary_tier: GlossaryTier,
    pub glossary_priority: u16,
    pub matched_on: TermMatchKind,
    pub matched_surface: String,
    pub location: String,
    pub classification: DataClassification,
    pub effective_perms: Vec<VaultPerm>,
    pub revision: u64,
    pub updated_at: Timestamp,
    pub updated_by: String,
}

/// Full editable terminology record returned by `lookup_term` and `upsert_term`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TermRecord {
    pub id: TermId,
    pub vault_id: VaultId,
    pub term: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub definition: String,
    /// Extended Markdown body (`null` is serialized explicitly per `SOMA-SPEC-TERMINOLOGY` §5.2).
    pub markdown_body: Option<String>,
    #[serde(default)]
    pub examples: Vec<String>,
    #[serde(default)]
    pub see_also: Vec<String>,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub acronym: bool,
    pub status: TermStatus,
    pub classification: DataClassification,
    pub audience: RecordAudience,
    pub revision: u64,
    pub updated_at: Timestamp,
    pub updated_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<TermProvenance>,
}

/// Concise terminology summary returned in `shadowed` lists and `list_terminology`.
///
/// For authorized human candidate review listings (`include_candidates: true`), the optional
/// editable fields below are populated so reviewers can inspect and approve without calling
/// `lookup_term`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TermSummary {
    pub id: TermId,
    pub term: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub definition: String,
    pub status: TermStatus,
    pub provenance: TermProvenance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<VaultId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub examples: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub see_also: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acronym: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<DataClassification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<RecordAudience>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

impl TermSummary {
    /// Builds a concise summary without optional candidate-review detail fields.
    pub fn concise(record: &TermRecord, provenance: TermProvenance) -> Self {
        Self {
            id: record.id,
            term: record.term.clone(),
            aliases: record.aliases.clone(),
            definition: record.definition.clone(),
            status: record.status,
            provenance,
            vault_id: None,
            markdown_body: None,
            examples: None,
            see_also: None,
            case_sensitive: None,
            acronym: None,
            classification: None,
            audience: None,
            revision: None,
            updated_at: None,
            updated_by: None,
        }
    }

    /// Builds a full review summary populated with editable `TermRecord` fields.
    pub fn full_for_review(record: &TermRecord, provenance: TermProvenance) -> Self {
        Self {
            id: record.id,
            term: record.term.clone(),
            aliases: record.aliases.clone(),
            definition: record.definition.clone(),
            status: record.status,
            provenance,
            vault_id: Some(record.vault_id),
            markdown_body: record.markdown_body.clone(),
            examples: Some(record.examples.clone()),
            see_also: Some(record.see_also.clone()),
            case_sensitive: Some(record.case_sensitive),
            acronym: Some(record.acronym),
            classification: Some(record.classification),
            audience: Some(record.audience.clone()),
            revision: Some(record.revision),
            updated_at: Some(record.updated_at.clone()),
            updated_by: Some(record.updated_by.clone()),
        }
    }
}

/// Intra-Vault collision diagnostic reported for hand-edited mounted terminology files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TermConflictDiagnostic {
    pub vault_id: VaultId,
    pub vault_slug: String,
    pub normalized_key: String,
    pub term_ids: Vec<TermId>,
    pub locations: Vec<String>,
    pub message: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes the deterministic SHA-256 payload digest for `upsert_term` `ApprovalAttestation` binding.
///
/// # Panics
///
/// Panics only if `serde_json` fails to serialize the canonical payload.
#[allow(clippy::too_many_arguments)]
pub fn terminology_upsert_payload_sha256(
    vault_id: VaultId,
    term_id: Option<TermId>,
    base_revision: Option<u64>,
    term: &str,
    aliases: Option<&[String]>,
    definition: &str,
    markdown_body: Option<&str>,
    examples: Option<&[String]>,
    see_also: Option<&[String]>,
    case_sensitive: Option<bool>,
    acronym: Option<bool>,
    classification: Option<DataClassification>,
    audience: Option<&RecordAudience>,
) -> String {
    #[derive(Serialize)]
    struct Payload<'a> {
        kind: &'static str,
        vault_id: VaultId,
        term_id: Option<TermId>,
        base_revision: Option<u64>,
        term: &'a str,
        aliases: Option<&'a [String]>,
        definition: &'a str,
        markdown_body: Option<&'a str>,
        examples: Option<&'a [String]>,
        see_also: Option<&'a [String]>,
        case_sensitive: Option<bool>,
        acronym: Option<bool>,
        classification: Option<DataClassification>,
        audience: Option<&'a RecordAudience>,
    }
    let bytes = serde_json::to_vec(&Payload {
        kind: "upsert_term",
        vault_id,
        term_id,
        base_revision,
        term,
        aliases,
        definition,
        markdown_body,
        examples,
        see_also,
        case_sensitive,
        acronym,
        classification,
        audience,
    })
    .expect("canonical terminology upsert payload serialization must succeed");
    sha256_hex(&bytes)
}
