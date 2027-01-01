//! Authorization, capability envelope, taint, and cue contracts for `engramd`.
//!
//! Aligns with `docs/architecture/authorization.md` (§1.5, §3.2, §3.5, §4.1, §4.4).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{HostId, MemoryId, Timestamp, TurnId, WorkspaceId};
use crate::visibility::Principal;

/// Identifies a configured Vault on `engramd`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct VaultId(pub Uuid);

impl VaultId {
    /// Wraps an existing UUID.
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Generates a random `UUIDv4` vault identifier.
    pub fn new_v4() -> Self {
        Self(Uuid::new_v4())
    }

    /// Returns the underlying UUID.
    pub fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for VaultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for VaultId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::from_str(s).map(Self)
    }
}

/// Vault kind configured in `engram.toml`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum VaultKind {
    /// Always-accessible mounted filesystem directory.
    MountedDir,
    /// Workspace-scoped Markdown documents with folders and visibility isolation.
    WorkspaceDocs,
    /// Single agent's private durable memory vault.
    AgentMind,
    /// Shared project/household/organization memory vault.
    SharedMind,
}

/// Permission granted against a Vault.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum VaultPerm {
    /// Read, list, search, get, and export records.
    Read,
    /// Include records in early-turn priming (`prime => read`).
    Prime,
    /// Create, edit, update, remember, patch, supersede, forget, or import records.
    Write,
    /// Administrative vault operations.
    Admin,
}

/// Normalizes a Vault permission set per `docs/architecture/authorization.md` §1.5 & §3.2:
///
/// 1. When `!allow_admin`, strips `admin` before expansion so bots/peers cannot widen via `admin`.
/// 2. `admin` implies `{read, prime, write, admin}`.
/// 3. `prime ∈ P => read ∈ P` (strips `prime` when `read` is absent).
/// 4. `read_only => P ⊆ {read, prime}`.
pub fn normalize_vault_perms_for_subject(
    perms: &BTreeSet<VaultPerm>,
    read_only: bool,
    allow_admin: bool,
) -> BTreeSet<VaultPerm> {
    crate::security_kernel::VaultPermSet::from_engram_set(perms)
        .normalize(read_only, allow_admin)
        .to_engram_set()
}

/// Normalizes a Vault permission set allowing `admin` expansion (for human principals).
pub fn normalize_vault_perms(perms: &BTreeSet<VaultPerm>, read_only: bool) -> BTreeSet<VaultPerm> {
    normalize_vault_perms_for_subject(perms, read_only, true)
}

/// Ordered data classification tiers (`Public < Internal < Confidential < Restricted`).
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
pub enum DataClassification {
    Public,
    #[default]
    Internal,
    Confidential,
    Restricted,
}

/// Ordered integrity tiers (`T4UntrustedExternal < T3ToolOrDoc < T2Agent < T1VerifiedHuman < T0Operator`).
///
/// Ordered ascending by trust so `Ord::min()` computes monotonic trust attenuation
/// per `docs/architecture/authorization.md` §4.1.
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
pub enum IntegrityTier {
    #[serde(rename = "t4_untrusted_external")]
    T4UntrustedExternal,
    #[serde(rename = "t3_tool_or_doc")]
    T3ToolOrDoc,
    #[serde(rename = "t2_agent")]
    #[default]
    T2Agent,
    #[serde(rename = "t1_verified_human")]
    T1VerifiedHuman,
    #[serde(rename = "t0_operator")]
    T0Operator,
}

/// Record-level audience controlling who may read or prime a record.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordAudience {
    /// Default vault audience (readable by anyone with vault `Read`).
    #[default]
    VaultDefault,
    /// Explicit set of principal IDs; every live channel viewer must be a member.
    Principals { ids: BTreeSet<String> },
}

/// Audit record attached when a human approver promotes or declassifies a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeclassificationRecord {
    pub principal_id: String,
    pub approval_id: Uuid,
    pub approved_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Sensitive taint tags that accumulate monotonically across a turn.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveTag {
    PeerTainted,
    SecretCandidate,
    RestrictedSource,
}

/// Monotonic taint label carried on turns and derived records.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct TaintLabel {
    /// Narrowing confidentiality audience set (principal identifiers).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub conf_audience: BTreeSet<String>,
    /// Minimum integrity tier across all contributing inputs.
    #[serde(default)]
    pub integrity_tier: IntegrityTier,
    /// Union of sensitive tags across all contributing inputs.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub sensitive_tags: BTreeSet<SensitiveTag>,
}

/// Payload-bound human approval attestation for shared-vault promotion or declassification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalAttestation {
    pub approval_id: Uuid,
    pub approver_principal_id: String,
    pub gate: String,
    pub payload_sha256: String,
    pub approved_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub issuer_host_id: HostId,
    /// 64 lowercase hex characters encoding the 32-byte Ed25519 public key.
    pub issuer_pubkey: String,
    /// 128 lowercase hex characters encoding the 64-byte Ed25519 signature.
    pub ed25519_sig: String,
}

#[derive(Serialize)]
struct UnsignedApprovalAttestation<'a> {
    approval_id: &'a Uuid,
    approver_principal_id: &'a str,
    gate: &'a str,
    payload_sha256: &'a str,
    approved_at: &'a Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: &'a Option<String>,
    issuer_host_id: &'a HostId,
    issuer_pubkey: &'a str,
}

impl ApprovalAttestation {
    /// Returns the deterministic bytes signed by `ed25519_sig`.
    ///
    /// # Panics
    ///
    /// Panics only if `serde_json` fails to serialize the unsigned payload.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        const PREFIX: &[u8] = b"soma-approval-attestation-v1:";
        let unsigned = UnsignedApprovalAttestation {
            approval_id: &self.approval_id,
            approver_principal_id: &self.approver_principal_id,
            gate: &self.gate,
            payload_sha256: &self.payload_sha256,
            approved_at: &self.approved_at,
            reason: &self.reason,
            issuer_host_id: &self.issuer_host_id,
            issuer_pubkey: &self.issuer_pubkey,
        };
        let body = serde_json::to_vec(&unsigned)
            .expect("canonical ApprovalAttestation serialization must succeed");
        let mut out = Vec::with_capacity(PREFIX.len() + body.len());
        out.extend_from_slice(PREFIX);
        out.extend_from_slice(&body);
        out
    }
}

/// Ed25519-signed capability envelope transmitted from `somad` to `engramd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScopeAssertion {
    pub assertion_id: Uuid,
    pub issuer_host_id: HostId,
    /// 64 lowercase hex characters encoding the 32-byte Ed25519 public key.
    pub issuer_pubkey: String,
    pub turn_id: TurnId,
    pub actor: Principal,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegators: Vec<Principal>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub channel_viewers: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vault_grants: BTreeMap<VaultId, BTreeSet<VaultPerm>>,
    pub max_classification: DataClassification,
    pub policy_generation: u64,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint: Option<TaintLabel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalAttestation>,
    /// 128 lowercase hex characters encoding the 64-byte Ed25519 signature.
    pub ed25519_sig: String,
}

#[derive(Serialize)]
struct UnsignedScopeAssertion<'a> {
    assertion_id: &'a Uuid,
    issuer_host_id: &'a HostId,
    issuer_pubkey: &'a str,
    turn_id: &'a TurnId,
    actor: &'a Principal,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    delegators: &'a Vec<Principal>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    channel_viewers: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_id: &'a Option<WorkspaceId>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    vault_grants: &'a BTreeMap<VaultId, BTreeSet<VaultPerm>>,
    max_classification: &'a DataClassification,
    policy_generation: u64,
    issued_at: &'a Timestamp,
    expires_at: &'a Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    taint: &'a Option<TaintLabel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval: &'a Option<ApprovalAttestation>,
}

impl ScopeAssertion {
    /// Returns the deterministic bytes signed by `ed25519_sig`.
    ///
    /// # Panics
    ///
    /// Panics only if `serde_json` fails to serialize the unsigned payload.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        const PREFIX: &[u8] = b"soma-scope-assertion-v1:";
        let unsigned = UnsignedScopeAssertion {
            assertion_id: &self.assertion_id,
            issuer_host_id: &self.issuer_host_id,
            issuer_pubkey: &self.issuer_pubkey,
            turn_id: &self.turn_id,
            actor: &self.actor,
            delegators: &self.delegators,
            channel_viewers: &self.channel_viewers,
            workspace_id: &self.workspace_id,
            vault_grants: &self.vault_grants,
            max_classification: &self.max_classification,
            policy_generation: self.policy_generation,
            issued_at: &self.issued_at,
            expires_at: &self.expires_at,
            taint: &self.taint,
            approval: &self.approval,
        };
        let body = serde_json::to_vec(&unsigned)
            .expect("canonical ScopeAssertion serialization must succeed");
        let mut out = Vec::with_capacity(PREFIX.len() + body.len());
        out.extend_from_slice(PREFIX);
        out.extend_from_slice(&body);
        out
    }
}

/// Structured cue metadata indexed alongside memory records for cue-weighted recall.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct MemoryCues {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub who: Vec<String>,
    #[serde(default, rename = "where", skip_serializing_if = "Vec::is_empty")]
    pub where_ctx: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topic: Vec<String>,
}

impl MemoryCues {
    /// Returns true if all cue vectors are empty.
    pub fn is_empty(&self) -> bool {
        self.who.is_empty()
            && self.where_ctx.is_empty()
            && self.task.is_empty()
            && self.entities.is_empty()
            && self.topic.is_empty()
    }
}

/// Reference to a source document or memory record for live revocation checks.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct SourceRef {
    pub vault_id: VaultId,
    pub record_id: MemoryId,
}

/// Returns the canonical bytes signed for `InvalidatePolicyGeneration`.
///
/// # Panics
///
/// Panics only if `serde_json` fails to serialize the payload.
pub fn policy_invalidation_signing_bytes(
    issuer_host_id: &HostId,
    issuer_pubkey: &str,
    min_generation: u64,
    issued_at: &Timestamp,
) -> Vec<u8> {
    const PREFIX: &[u8] = b"soma-policy-invalidation-v1:";
    #[derive(Serialize)]
    struct Payload<'a> {
        issuer_host_id: &'a HostId,
        issuer_pubkey: &'a str,
        min_generation: u64,
        issued_at: &'a Timestamp,
    }
    let body = serde_json::to_vec(&Payload {
        issuer_host_id,
        issuer_pubkey,
        min_generation,
        issued_at,
    })
    .expect("canonical invalidation serialization must succeed");
    let mut out = Vec::with_capacity(PREFIX.len() + body.len());
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(&body);
    out
}

/// Returns the canonical bytes signed for `IssuerHeartbeat`.
///
/// # Panics
///
/// Panics only if `serde_json` fails to serialize the payload.
pub fn issuer_heartbeat_signing_bytes(
    issuer_host_id: &HostId,
    issuer_pubkey: &str,
    policy_generation: u64,
    issued_at: &Timestamp,
) -> Vec<u8> {
    const PREFIX: &[u8] = b"soma-issuer-heartbeat-v1:";
    #[derive(Serialize)]
    struct Payload<'a> {
        issuer_host_id: &'a HostId,
        issuer_pubkey: &'a str,
        policy_generation: u64,
        issued_at: &'a Timestamp,
    }
    let body = serde_json::to_vec(&Payload {
        issuer_host_id,
        issuer_pubkey,
        policy_generation,
        issued_at,
    })
    .expect("canonical heartbeat serialization must succeed");
    let mut out = Vec::with_capacity(PREFIX.len() + body.len());
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(&body);
    out
}
