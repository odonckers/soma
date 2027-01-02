//! Authorization enforcement for `engramd` (`OOS-15` / `INV-AUTH-01, 03, 05, 10`).
//!
//! Concrete AEL verifier symbols exported from this module:
//! - [`intersect_vault_scope`] (`INV-AUTH-01`)
//! - [`admit_record`] (`INV-AUTH-03`)
//! - [`evaluate_writeback_gate`] (`INV-AUTH-05`)
//! - [`invalidate_policy_generation`] (`INV-AUTH-10`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use synapse::engram::authz::normalize_vault_perms_for_subject;
use synapse::engram::{
    ApprovalAttestation, DataClassification, IntegrityTier, ScopeAssertion, SensitiveTag,
    SourceRef, TaintLabel, TermStatus, VaultId, VaultKind, VaultPerm, normalize_vault_perms,
    policy_invalidation_signing_bytes,
};
pub use synapse::engram::{DeclassificationRecord, RecordAudience};
use synapse::error::ErrorCode;
use synapse::ids::{HostId, MemoryId, Timestamp, WorkspaceId};

use crate::config::{
    EngramConfig, EngramMode, IssuerConfig, OwnerIdentity, TokenGrantConfig, WritePolicy,
    sha256_hex,
};
use crate::time::timestamp_to_unix_secs;

/// Maximum recursive depth for live `source_refs` / `derived_from` admission checks.
pub const MAX_SOURCE_REF_DEPTH: usize = 8;

/// Lifecycle status of a record checked during pre-retrieval admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    Active,
    Candidate,
    Superseded,
    Forgotten,
}

/// Minimal metadata required by the 4-stage pre-scoring index predicate [`admit_record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordAuthMeta {
    pub vault_id: VaultId,
    pub record_id: MemoryId,
    pub status: RecordStatus,
    pub audience: RecordAudience,
    pub classification: DataClassification,
    pub source_refs: Vec<SourceRef>,
    pub derived_from: Vec<MemoryId>,
}

/// Resolved effective authorization scope for a single request or subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveScope {
    pub principal_id: String,
    pub is_direct_person: bool,
    pub is_local_owner: bool,
    pub channel_viewers: BTreeSet<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub vault_perms: BTreeMap<VaultId, BTreeSet<VaultPerm>>,
    pub max_classification: DataClassification,
    pub taint: TaintLabel,
    pub approval: Option<ApprovalAttestation>,
    pub issuer_host_id: Option<HostId>,
}

impl EffectiveScope {
    /// Returns the effective permissions for `vault_id`, or an empty set if none.
    pub fn perms_for(&self, vault_id: VaultId) -> BTreeSet<VaultPerm> {
        self.vault_perms.get(&vault_id).cloned().unwrap_or_default()
    }

    /// Returns whether `required` is a subset of effective permissions on `vault_id`.
    pub fn has_vault_perms(&self, vault_id: VaultId, required: &[VaultPerm]) -> bool {
        let Some(granted) = self.vault_perms.get(&vault_id) else {
            return false;
        };
        required.iter().all(|p| granted.contains(p))
    }

    /// Builds an `EffectiveScope` for the `LocalUnixOwner` in `mode = "personal"`.
    pub fn local_personal_owner(cfg: &EngramConfig, owner: &OwnerIdentity) -> Self {
        let mut vault_perms = BTreeMap::new();
        let all = BTreeSet::from([
            VaultPerm::Read,
            VaultPerm::Prime,
            VaultPerm::Write,
            VaultPerm::Admin,
        ]);
        for vault in cfg.vaults.values() {
            vault_perms.insert(vault.id, normalize_vault_perms(&all, vault.read_only));
        }
        let pid = owner.principal_id();
        Self {
            principal_id: pid.clone(),
            is_direct_person: true,
            is_local_owner: true,
            channel_viewers: BTreeSet::from([pid]),
            workspace_id: None,
            vault_perms,
            max_classification: DataClassification::Restricted,
            taint: TaintLabel {
                conf_audience: BTreeSet::new(),
                integrity_tier: IntegrityTier::T0Operator,
                sensitive_tags: BTreeSet::new(),
            },
            approval: None,
            issuer_host_id: None,
        }
    }

    /// Builds an `EffectiveScope` from a static `[grants.tokens.<name>]` entry.
    pub fn from_token_grant(
        cfg: &EngramConfig,
        grant: &TokenGrantConfig,
        now_secs: i64,
    ) -> Result<Self, AuthzError> {
        if let Some(exp) = &grant.expires_at {
            let exp_secs = timestamp_to_unix_secs(exp).ok_or_else(|| {
                AuthzError::new(ErrorCode::Unauthenticated, "invalid token expiry")
            })?;
            if now_secs >= exp_secs {
                return Err(AuthzError::new(
                    ErrorCode::Unauthenticated,
                    "bearer token expired",
                ));
            }
        }
        let mut vault_perms = BTreeMap::new();
        for (vid, perms) in &grant.vaults {
            let Some((_, vcfg)) = cfg.vault_by_id(*vid) else {
                continue;
            };
            let ro = grant.read_only || vcfg.read_only;
            let norm = normalize_vault_perms_for_subject(
                perms,
                ro,
                grant.principal_id.starts_with("person:"),
            );
            if !norm.is_empty() {
                vault_perms.insert(*vid, norm);
            }
        }
        Ok(Self {
            principal_id: grant.principal_id.clone(),
            is_direct_person: grant.principal_id.starts_with("person:"),
            is_local_owner: false,
            channel_viewers: BTreeSet::from([grant.principal_id.clone()]),
            workspace_id: grant.workspace_id,
            vault_perms,
            max_classification: grant.max_classification,
            taint: TaintLabel {
                conf_audience: BTreeSet::from([grant.principal_id.clone()]),
                integrity_tier: IntegrityTier::T2Agent,
                sensitive_tags: BTreeSet::new(),
            },
            approval: None,
            issuer_host_id: None,
        })
    }
}

/// Authorization failure carrying a Synapse [`ErrorCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthzError {
    pub code: ErrorCode,
    pub message: String,
}

impl AuthzError {
    /// Constructs a new `AuthzError`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for AuthzError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AuthzError {}

/// Durable per-issuer policy generation floors and in-memory freshness tracking.
#[derive(Debug, Clone)]
pub struct PolicyGenerationStore {
    /// Durably persisted minimum accepted `policy_generation` per issuer.
    floors: BTreeMap<HostId, u64>,
    /// Last Unix second at which issuer freshness was verified (heartbeat/invalidation).
    fresh_until_secs: BTreeMap<HostId, i64>,
    /// Forced offline fail-closed flag set when persistence/`fsync` fails.
    offline_fail_closed: bool,
}

impl PolicyGenerationStore {
    /// Loads `<state_dir>/policy_generations.json` if present.
    ///
    /// Note: `fresh_until_secs` starts **empty** on restart so `engramd` fails closed
    /// (`ErrorCode::Unavailable`) until issuer epoch freshness is established via heartbeat
    /// or policy invalidation (`docs/architecture/authorization.md` §3.5 & §5.3).
    pub fn load(state_dir: &Path) -> Result<Self, AuthzError> {
        let path = state_dir.join("policy_generations.json");
        let floors = if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| {
                AuthzError::new(
                    ErrorCode::Unavailable,
                    format!("failed to read policy_generations.json: {e}"),
                )
            })?;
            serde_json::from_str(&raw).map_err(|e| {
                AuthzError::new(
                    ErrorCode::Unavailable,
                    format!("corrupt policy_generations.json: {e}"),
                )
            })?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            floors,
            fresh_until_secs: BTreeMap::new(),
            offline_fail_closed: false,
        })
    }

    /// Returns a copy of persisted `min_policy_generation` floors.
    pub fn floors(&self) -> BTreeMap<HostId, u64> {
        self.floors.clone()
    }

    /// Returns whether the store has entered offline fail-closed mode after an I/O failure.
    pub fn is_offline_fail_closed(&self) -> bool {
        self.offline_fail_closed
    }

    /// Marks an issuer as fresh for `ttl_secs` starting at `now_secs`.
    pub fn mark_fresh(&mut self, issuer: HostId, now_secs: i64, ttl_secs: u64) {
        let delta = i64::try_from(ttl_secs).unwrap_or(60);
        self.fresh_until_secs
            .insert(issuer, now_secs.saturating_add(delta));
    }

    /// Returns true if issuer epoch freshness is currently valid at `now_secs`.
    pub fn is_fresh(&self, issuer: HostId, now_secs: i64) -> bool {
        self.fresh_until_secs
            .get(&issuer)
            .is_some_and(|until| now_secs <= *until)
    }

    /// Returns the persisted floor for `issuer` (defaults to `0`).
    pub fn min_generation(&self, issuer: HostId) -> u64 {
        self.floors.get(&issuer).copied().unwrap_or(0)
    }

    /// Atomically updates and `fsync`s `min_policy_generation` for `issuer`.
    pub fn persist_floor(
        &mut self,
        state_dir: &Path,
        issuer: HostId,
        new_floor: u64,
    ) -> Result<u64, AuthzError> {
        let current = self.min_generation(issuer);
        let next = synapse::security_kernel::advance_epoch_floor(current, new_floor);
        self.floors.insert(issuer, next);

        let result = (|| -> std::io::Result<()> {
            fs::create_dir_all(state_dir)?;
            let tmp_path = state_dir.join("policy_generations.json.tmp");
            let final_path = state_dir.join("policy_generations.json");
            let bytes = serde_json::to_vec_pretty(&self.floors).map_err(std::io::Error::other)?;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            fs::rename(&tmp_path, &final_path)?;
            let dir = fs::File::open(state_dir)?;
            dir.sync_all()?;
            Ok(())
        })();

        if let Err(err) = result {
            self.offline_fail_closed = true;
            return Err(AuthzError::new(
                ErrorCode::Unavailable,
                format!("policy floor persistence failed (fail-closed): {err}"),
            ));
        }

        Ok(next)
    }
}

/// Decodes a hex string of exact byte length `N`.
fn decode_hex<const N: usize>(raw: &str) -> Result<[u8; N], AuthzError> {
    if raw.len() != N * 2 {
        return Err(AuthzError::new(
            ErrorCode::Unauthenticated,
            "invalid hex length for cryptographic field",
        ));
    }
    let mut out = [0u8; N];
    let bytes = raw.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, AuthzError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AuthzError::new(
            ErrorCode::Unauthenticated,
            "invalid hex character",
        )),
    }
}

/// Verifies an Ed25519 signature against the pinned `[trust.issuers.<alias>]` public key digest.
pub fn verify_issuer_ed25519(
    issuer: &IssuerConfig,
    pubkey_hex: &str,
    sig_hex: &str,
    signing_bytes: &[u8],
) -> Result<(), AuthzError> {
    let pubkey_bytes = decode_hex::<32>(pubkey_hex)?;
    let actual_pin = sha256_hex(&pubkey_bytes);
    if actual_pin != issuer.ed25519_pubkey_sha256 {
        return Err(AuthzError::new(
            ErrorCode::Unauthenticated,
            "issuer public key SHA-256 does not match configured pin",
        ));
    }
    let sig_bytes = decode_hex::<64>(sig_hex)?;
    let vk = VerifyingKey::from_bytes(&pubkey_bytes)
        .map_err(|_| AuthzError::new(ErrorCode::Unauthenticated, "invalid Ed25519 public key"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(signing_bytes, &sig).map_err(|_| {
        AuthzError::new(
            ErrorCode::Unauthenticated,
            "invalid Ed25519 signature on capability frame",
        )
    })
}

/// Evaluates an `EngramRequest::VaultList` metadata scope for a `ScopeAssertion`.
///
/// Reuses the exact same signature, issuer trust, TTL, epoch floor, and freshness checks
/// as [`intersect_vault_scope`], and additionally permits `VaultKind::WorkspaceDocs` metadata
/// rows explicitly present in `assertion.vault_grants` when `assertion.workspace_id.is_none()`.
pub fn intersect_vault_list_scope(
    cfg: &EngramConfig,
    assertion: &ScopeAssertion,
    gen_store: &PolicyGenerationStore,
    now_secs: i64,
) -> Result<EffectiveScope, AuthzError> {
    let mut scope = intersect_vault_scope(cfg, assertion, gen_store, now_secs)?;
    if assertion.workspace_id.is_none() {
        for (vault_id, asserted_perms) in &assertion.vault_grants {
            let Some((_, vcfg)) = cfg.vault_by_id(*vault_id) else {
                continue;
            };
            if vcfg.kind != VaultKind::WorkspaceDocs {
                continue;
            }
            if !vcfg.allowed_issuers.is_empty()
                && !vcfg.allowed_issuers.contains(&assertion.issuer_host_id)
            {
                continue;
            }
            let allow_admin = matches!(
                assertion.actor.subject,
                synapse::visibility::PrincipalSubject::Person { .. }
            );
            let norm =
                normalize_vault_perms_for_subject(asserted_perms, vcfg.read_only, allow_admin);
            if !norm.is_empty() {
                scope.vault_perms.insert(*vault_id, norm);
            }
        }
    }
    Ok(scope)
}

/// **AEL verifier (`INV-AUTH-01`):** Verifies a `ScopeAssertion` and intersects its
/// vault grants with local vault ceilings (`read_only`, `workspace_id`, `max_classification`,
/// `allowed_issuers`, and `normalize_vault_perms`).
#[allow(clippy::too_many_lines)]
pub fn intersect_vault_scope(
    cfg: &EngramConfig,
    assertion: &ScopeAssertion,
    gen_store: &PolicyGenerationStore,
    now_secs: i64,
) -> Result<EffectiveScope, AuthzError> {
    if gen_store.is_offline_fail_closed() {
        return Err(AuthzError::new(
            ErrorCode::Unavailable,
            "policy generation store is offline fail-closed",
        ));
    }

    let (_, issuer) = cfg
        .issuer_by_host_id(assertion.issuer_host_id)
        .ok_or_else(|| AuthzError::new(ErrorCode::Unauthenticated, "unknown issuer_host_id"))?;

    verify_issuer_ed25519(
        issuer,
        &assertion.issuer_pubkey,
        &assertion.ed25519_sig,
        &assertion.canonical_signing_bytes(),
    )?;

    let issued_secs = timestamp_to_unix_secs(&assertion.issued_at)
        .ok_or_else(|| AuthzError::new(ErrorCode::Malformed, "invalid assertion issued_at"))?;
    let expires_secs = timestamp_to_unix_secs(&assertion.expires_at)
        .ok_or_else(|| AuthzError::new(ErrorCode::Malformed, "invalid assertion expires_at"))?;
    if expires_secs <= issued_secs {
        return Err(AuthzError::new(
            ErrorCode::Unauthenticated,
            "assertion expires_at must be after issued_at",
        ));
    }
    let ttl = u64::try_from(expires_secs - issued_secs).unwrap_or(u64::MAX);
    if ttl > issuer.max_assertion_ttl_secs {
        return Err(AuthzError::new(
            ErrorCode::Unauthenticated,
            format!(
                "assertion TTL {ttl}s exceeds issuer max {}s",
                issuer.max_assertion_ttl_secs
            ),
        ));
    }
    if now_secs >= expires_secs {
        return Err(AuthzError::new(
            ErrorCode::Unauthenticated,
            "assertion has expired",
        ));
    }

    let floor = gen_store.min_generation(assertion.issuer_host_id);
    if !synapse::security_kernel::admit_scoped_epoch(
        false,
        gen_store.is_fresh(assertion.issuer_host_id, now_secs),
        assertion.policy_generation,
        floor,
    ) {
        if assertion.policy_generation < floor {
            return Err(AuthzError::new(
                ErrorCode::Unauthenticated,
                format!(
                    "assertion policy_generation {} below floor {floor}",
                    assertion.policy_generation
                ),
            ));
        }
        return Err(AuthzError::new(
            ErrorCode::Unavailable,
            "issuer epoch freshness not established",
        ));
    }

    // Intersect every asserted vault grant with local vault ceilings.
    let mut vault_perms = BTreeMap::new();
    for (vault_id, asserted_perms) in &assertion.vault_grants {
        let Some((_, vcfg)) = cfg.vault_by_id(*vault_id) else {
            continue;
        };
        if !vcfg.allowed_issuers.is_empty()
            && !vcfg.allowed_issuers.contains(&assertion.issuer_host_id)
        {
            continue;
        }
        if vcfg.kind == VaultKind::WorkspaceDocs && assertion.workspace_id != vcfg.workspace_id {
            continue;
        }
        let allow_admin = matches!(
            assertion.actor.subject,
            synapse::visibility::PrincipalSubject::Person { .. }
        );
        let norm = normalize_vault_perms_for_subject(asserted_perms, vcfg.read_only, allow_admin);
        if !norm.is_empty() {
            vault_perms.insert(*vault_id, norm);
        }
    }

    let (principal_id, is_direct_person) = match &assertion.actor.subject {
        synapse::visibility::PrincipalSubject::Person { id } => (format!("person:{id}"), true),
        synapse::visibility::PrincipalSubject::Bot { id } => (format!("bot:{id}"), false),
        synapse::visibility::PrincipalSubject::Daemon { name } => (format!("daemon:{name}"), false),
        synapse::visibility::PrincipalSubject::Guest { id } => (format!("guest:{id}"), false),
    };

    let taint = assertion.taint.clone().unwrap_or_else(|| TaintLabel {
        conf_audience: assertion.channel_viewers.clone(),
        integrity_tier: IntegrityTier::T2Agent,
        sensitive_tags: BTreeSet::new(),
    });

    Ok(EffectiveScope {
        principal_id,
        is_direct_person,
        is_local_owner: false,
        channel_viewers: assertion.channel_viewers.clone(),
        workspace_id: assertion.workspace_id,
        vault_perms,
        max_classification: assertion.max_classification,
        taint,
        approval: assertion.approval.clone(),
        issuer_host_id: Some(assertion.issuer_host_id),
    })
}

/// **AEL verifier (`INV-AUTH-03`):** 4-stage pre-scoring index predicate.
///
/// 1. Vault permission check (`required_perms ⊆ EffVaultPerms(v)`).
/// 2. Record status & audience check (`!V.is_empty() && (VaultDefault || V ⊆ audience)`).
///    Empty/unknown `V` admits only `Public` + `VaultDefault`.
/// 3. Classification ceiling (`r.classification <= scope.max_classification`) AND live
///    recursive `Read` admission on every entry in `source_refs` and `derived_from`.
/// 4. Returns `bool` so unauthorized items never enter BM25 scoring or `left_out`.
pub fn admit_record<F>(
    scope: &EffectiveScope,
    meta: &RecordAuthMeta,
    required_perms: &[VaultPerm],
    vault_max_classification: DataClassification,
    lookup: &F,
) -> bool
where
    F: Fn(VaultId, MemoryId) -> Option<RecordAuthMeta>,
{
    let mut visited = BTreeSet::new();
    admit_record_inner(
        scope,
        meta,
        required_perms,
        vault_max_classification,
        lookup,
        &mut visited,
        0,
    )
}

fn admit_record_inner<F>(
    scope: &EffectiveScope,
    meta: &RecordAuthMeta,
    required_perms: &[VaultPerm],
    vault_max_classification: DataClassification,
    lookup: &F,
    visited: &mut BTreeSet<(VaultId, MemoryId)>,
    depth: usize,
) -> bool
where
    F: Fn(VaultId, MemoryId) -> Option<RecordAuthMeta>,
{
    if depth > MAX_SOURCE_REF_DEPTH {
        return false;
    }
    if !visited.insert((meta.vault_id, meta.record_id)) {
        return true;
    }

    // Stage 1: vault partition permission check.
    if !scope.has_vault_perms(meta.vault_id, required_perms) {
        return false;
    }

    // Stage 2: status & audience check.
    if meta.status != RecordStatus::Active {
        return false;
    }
    let audience_ok = if scope.channel_viewers.is_empty() {
        meta.classification == DataClassification::Public
            && matches!(meta.audience, RecordAudience::VaultDefault)
    } else {
        match &meta.audience {
            RecordAudience::VaultDefault => true,
            RecordAudience::Principals { ids } => scope.channel_viewers.is_subset(ids),
        }
    };
    if !audience_ok {
        return false;
    }

    // Stage 3: classification ceiling (scope ∩ vault ceiling) + live source_refs/derived_from.
    let eff_max = scope.max_classification.min(vault_max_classification);
    if meta.classification > eff_max {
        return false;
    }

    for src in &meta.source_refs {
        let Some(src_meta) = lookup(src.vault_id, src.record_id) else {
            return false;
        };
        if !admit_record_inner(
            scope,
            &src_meta,
            &[VaultPerm::Read],
            vault_max_classification,
            lookup,
            visited,
            depth + 1,
        ) {
            return false;
        }
    }

    for parent_id in &meta.derived_from {
        let Some(parent_meta) = lookup(meta.vault_id, *parent_id) else {
            return false;
        };
        if !admit_record_inner(
            scope,
            &parent_meta,
            &[VaultPerm::Read],
            vault_max_classification,
            lookup,
            visited,
            depth + 1,
        ) {
            return false;
        }
    }

    true
}

/// Scans text for known secret/credential patterns without returning or logging matched bytes.
pub fn contains_secret_material(text: &str) -> bool {
    const MARKERS: &[&str] = &[
        "sdt_",
        "sbt_",
        "spt_",
        "-----BEGIN ",
        "PRIVATE KEY-----",
        "sk-",
        "ghp_",
        "github_pat_",
        "AKIA",
        "Bearer ",
    ];
    MARKERS.iter().any(|marker| text.contains(marker))
}

/// Decision returned by [`evaluate_writeback_gate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WritebackDecision {
    /// Admit as an active record (with optional `declassified_by` attribution).
    Allow {
        status: RecordStatus,
        declassified_by: Option<DeclassificationRecord>,
    },
    /// Quarantine as `candidate` (`T4UntrustedExternal`).
    QuarantineCandidate,
    /// Hard refusal (`ErrorCode::Forbidden` or `ErrorCode::MountReadOnly`).
    Deny {
        code: ErrorCode,
        reason: &'static str,
    },
}

/// Decision returned by [`evaluate_terminology_write_gate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminologyWriteDecision {
    Allow {
        status: TermStatus,
        declassified_by: Option<DeclassificationRecord>,
    },
    QuarantineCandidate,
    Deny {
        code: ErrorCode,
        reason: &'static str,
    },
}

/// **AEL verifier (`INV-TERM-02`):** Review-only admission predicate for `status == candidate`
/// terminology entries requested via `list_terminology { include_candidates: true }`.
///
/// Admits a candidate **solely** when the caller is an authenticated `Person` holding
/// `VaultPerm::Read` plus at least one of `{ VaultPerm::Write, VaultPerm::Admin }` on the
/// Vault, and all audience, classification, and live recursive `source_refs` checks pass.
pub fn admit_candidate_for_review<F>(
    cfg: &EngramConfig,
    scope: &EffectiveScope,
    meta: &RecordAuthMeta,
    depth: usize,
    resolve_source: &F,
) -> bool
where
    F: Fn(VaultId, MemoryId) -> Option<RecordAuthMeta>,
{
    if meta.status != RecordStatus::Candidate {
        return false;
    }
    if !scope.is_direct_person {
        return false;
    }
    if !scope.has_vault_perms(meta.vault_id, &[VaultPerm::Read]) {
        return false;
    }
    let can_review = scope.has_vault_perms(meta.vault_id, &[VaultPerm::Write])
        || scope.has_vault_perms(meta.vault_id, &[VaultPerm::Admin]);
    if !can_review {
        return false;
    }
    if depth > MAX_SOURCE_REF_DEPTH {
        return false;
    }
    let Some((_, vcfg)) = cfg.vault_by_id(meta.vault_id) else {
        return false;
    };
    if scope.channel_viewers.is_empty() {
        if meta.classification != DataClassification::Public {
            return false;
        }
    } else if let RecordAudience::Principals { ids } = &meta.audience
        && !scope.channel_viewers.is_subset(ids)
    {
        return false;
    }
    let eff_max = scope.max_classification.min(vcfg.max_classification);
    if meta.classification > eff_max {
        return false;
    }
    for sref in &meta.source_refs {
        let Some(src_meta) = resolve_source(sref.vault_id, sref.record_id) else {
            return false;
        };
        if !admit_record(
            scope,
            &src_meta,
            &[VaultPerm::Read],
            vcfg.max_classification,
            resolve_source,
        ) {
            return false;
        }
    }
    true
}

/// **AEL verifier (`INV-TERM-05`):** Evaluates secret scanner, `MountReadOnly`, `PeerTainted`
/// bot refusal, mandatory human `ApprovalAttestation` (including `T3ToolOrDoc` and
/// `T4UntrustedExternal` even in `mode = "personal"`), and `T4` candidate quarantine on
/// managed Vaults (only for creates, never demoting existing active entries).
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
pub fn evaluate_terminology_write_gate(
    cfg: &EngramConfig,
    scope: &EffectiveScope,
    vault_id: VaultId,
    is_update: bool,
    existing_status: Option<TermStatus>,
    existing_integrity: Option<IntegrityTier>,
    text_fields: &[&str],
    target_audience: &RecordAudience,
    payload_sha256: &str,
) -> TerminologyWriteDecision {
    // 1. Hard refusals.
    if text_fields.iter().any(|s| contains_secret_material(s)) {
        return TerminologyWriteDecision::Deny {
            code: ErrorCode::Forbidden,
            reason: "secret material detected in terminology entry",
        };
    }
    let Some((_, vcfg)) = cfg.vault_by_id(vault_id) else {
        return TerminologyWriteDecision::Deny {
            code: ErrorCode::NotFound,
            reason: "vault not found",
        };
    };
    if vcfg.kind == VaultKind::AgentMind {
        return TerminologyWriteDecision::Deny {
            code: ErrorCode::Forbidden,
            reason: "agent_mind vaults do not store shared terminology",
        };
    }
    if vcfg.read_only {
        return TerminologyWriteDecision::Deny {
            code: ErrorCode::MountReadOnly,
            reason: "target vault is read-only",
        };
    }
    if !scope.has_vault_perms(vault_id, &[VaultPerm::Write]) {
        return TerminologyWriteDecision::Deny {
            code: ErrorCode::Forbidden,
            reason: "missing write permission on target vault",
        };
    }
    if !scope.is_direct_person
        && scope
            .taint
            .sensitive_tags
            .contains(&SensitiveTag::PeerTainted)
    {
        return TerminologyWriteDecision::Deny {
            code: ErrorCode::Forbidden,
            reason: "peer_tainted bot turn cannot write terminology",
        };
    }

    let is_t4 = scope.taint.integrity_tier == IntegrityTier::T4UntrustedExternal;
    let low_integrity = scope.taint.integrity_tier < IntegrityTier::T2Agent;
    let widening = if scope.is_local_owner && scope.taint.conf_audience.is_empty() {
        false
    } else if scope.taint.conf_audience.is_empty() {
        match target_audience {
            RecordAudience::VaultDefault => !scope.is_direct_person,
            RecordAudience::Principals { ids } => !ids.is_empty(),
        }
    } else {
        match target_audience {
            RecordAudience::VaultDefault => !scope.is_direct_person,
            RecordAudience::Principals { ids } => !ids.is_subset(&scope.taint.conf_audience),
        }
    };
    let promoting_untrusted_candidate = existing_status == Some(TermStatus::Candidate)
        && existing_integrity.is_some_and(|t| t < IntegrityTier::T2Agent)
        && !scope.is_direct_person;

    let requires_approval = low_integrity
        || widening
        || vcfg.write_policy == WritePolicy::RequireApproval
        || vcfg.publish_gate.as_deref() == Some("pull_request_and_approval")
        || promoting_untrusted_candidate;

    if requires_approval {
        if let Some(att) = scope.approval.as_ref() {
            if let Some(declass) = verify_approval_attestation(cfg, att, payload_sha256) {
                return TerminologyWriteDecision::Allow {
                    status: TermStatus::Active,
                    declassified_by: Some(declass),
                };
            }
            return TerminologyWriteDecision::Deny {
                code: ErrorCode::Forbidden,
                reason: "invalid approval attestation for terminology write",
            };
        }
        if is_t4 && !scope.is_direct_person {
            // Mounted directories never accept unapproved T4 writes.
            if vcfg.kind == VaultKind::MountedDir {
                return TerminologyWriteDecision::Deny {
                    code: ErrorCode::Forbidden,
                    reason: "unapproved T4UntrustedExternal write forbidden on mounted_dir",
                };
            }
            // Existing active entries must never be demoted/overwritten by unapproved T4 writes.
            if is_update && existing_status == Some(TermStatus::Active) {
                return TerminologyWriteDecision::Deny {
                    code: ErrorCode::Forbidden,
                    reason: "unapproved T4UntrustedExternal cannot overwrite active term",
                };
            }
            if !is_update {
                return TerminologyWriteDecision::QuarantineCandidate;
            }
        }
        return TerminologyWriteDecision::Deny {
            code: ErrorCode::Forbidden,
            reason: "human approval attestation required for terminology write",
        };
    }

    TerminologyWriteDecision::Allow {
        status: TermStatus::Active,
        declassified_by: None,
    }
}

/// **AEL verifier (`INV-AUTH-05`):** Evaluates secret scanner, `peer_tainted` hard refusal,
/// `T4` candidate quarantine, and the 4-rule top-to-bottom Shared-Vault Promotion &
/// Declassification Gate (`docs/architecture/authorization.md` §4.4).
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
pub fn evaluate_writeback_gate(
    cfg: &EngramConfig,
    scope: &EffectiveScope,
    vault_id: VaultId,
    content: &str,
    target_kind: &str,
    target_audience: &BTreeSet<String>,
    subject_ids: &[String],
    payload_sha256: &str,
) -> WritebackDecision {
    // Rule 1: Hard refusals.
    if contains_secret_material(content) {
        return WritebackDecision::Deny {
            code: ErrorCode::Forbidden,
            reason: "secret material detected",
        };
    }
    let Some((_, vcfg)) = cfg.vault_by_id(vault_id) else {
        return WritebackDecision::Deny {
            code: ErrorCode::NotFound,
            reason: "vault not found",
        };
    };
    if vcfg.read_only {
        return WritebackDecision::Deny {
            code: ErrorCode::MountReadOnly,
            reason: "target vault is read-only",
        };
    }
    if !scope.has_vault_perms(vault_id, &[VaultPerm::Write]) {
        return WritebackDecision::Deny {
            code: ErrorCode::Forbidden,
            reason: "missing write permission on target vault",
        };
    }
    if scope
        .taint
        .sensitive_tags
        .contains(&SensitiveTag::PeerTainted)
    {
        return WritebackDecision::Deny {
            code: ErrorCode::Forbidden,
            reason: "peer_tainted turn cannot write to memory vault",
        };
    }

    // T4 untrusted external quarantine on agent_mind; blocked from skill/trait without approval.
    let is_t4 = scope.taint.integrity_tier == IntegrityTier::T4UntrustedExternal;
    let is_skill_or_trait = target_kind == "skill" || target_kind == "trait";
    let widening = if scope.is_local_owner && scope.taint.conf_audience.is_empty() {
        false
    } else if !scope.is_direct_person && target_audience.is_empty() {
        true
    } else if scope.taint.conf_audience.is_empty() {
        !target_audience.is_empty()
    } else {
        !target_audience.is_empty() && !target_audience.is_subset(&scope.taint.conf_audience)
    };
    let outside_subject = if scope.is_local_owner && scope.taint.conf_audience.is_empty() {
        false
    } else if scope.taint.conf_audience.is_empty() {
        !subject_ids.is_empty()
    } else {
        subject_ids
            .iter()
            .any(|s| !scope.taint.conf_audience.contains(s))
    };

    let requires_approval = vcfg.publish_gate.as_deref() == Some("pull_request_and_approval")
        || vcfg.write_policy == WritePolicy::RequireApproval
        || widening
        || outside_subject
        || (is_skill_or_trait && scope.taint.integrity_tier < IntegrityTier::T2Agent)
        || (vcfg.kind == VaultKind::SharedMind
            && scope.taint.integrity_tier < IntegrityTier::T2Agent);

    // Personal local owner bypasses approval prompt for own non-secret writes unless T4.
    if scope.is_local_owner && cfg.mode == EngramMode::Personal && !is_t4 {
        return WritebackDecision::Allow {
            status: RecordStatus::Active,
            declassified_by: None,
        };
    }

    // Rule 2: Mandatory approval gate.
    if requires_approval {
        let Some(att) = scope.approval.as_ref() else {
            if is_t4 && !is_skill_or_trait && vcfg.kind == VaultKind::AgentMind {
                return WritebackDecision::QuarantineCandidate;
            }
            return WritebackDecision::Deny {
                code: ErrorCode::Forbidden,
                reason: "approval attestation required for promotion or declassification",
            };
        };
        if let Some(declass) = verify_approval_attestation(cfg, att, payload_sha256) {
            return WritebackDecision::Allow {
                status: RecordStatus::Active,
                declassified_by: Some(declass),
            };
        }
        return WritebackDecision::Deny {
            code: ErrorCode::Forbidden,
            reason: "invalid approval attestation",
        };
    }

    // Rule 3: Auto-admit (or T4 candidate quarantine).
    if is_t4 {
        return WritebackDecision::QuarantineCandidate;
    }
    if vcfg.write_policy == WritePolicy::AutoWithinAudience
        && scope.taint.integrity_tier >= IntegrityTier::T2Agent
        && !widening
        && !outside_subject
    {
        return WritebackDecision::Allow {
            status: RecordStatus::Active,
            declassified_by: None,
        };
    }

    // Rule 4: Default fail-safe fallback.
    WritebackDecision::Deny {
        code: ErrorCode::Forbidden,
        reason: "write held by default fail-safe gate",
    }
}

fn verify_approval_attestation(
    cfg: &EngramConfig,
    att: &ApprovalAttestation,
    expected_payload_sha256: &str,
) -> Option<DeclassificationRecord> {
    if att.payload_sha256 != expected_payload_sha256 {
        return None;
    }
    if !att.approver_principal_id.starts_with("person:") {
        return None;
    }
    let (_, issuer) = cfg.issuer_by_host_id(att.issuer_host_id)?;
    verify_issuer_ed25519(
        issuer,
        &att.issuer_pubkey,
        &att.ed25519_sig,
        &att.canonical_signing_bytes(),
    )
    .ok()?;
    Some(DeclassificationRecord {
        principal_id: att.approver_principal_id.clone(),
        approval_id: att.approval_id,
        approved_at: att.approved_at.clone(),
        reason: att.reason.clone(),
    })
}

/// **AEL verifier (`INV-AUTH-10`):** Verifies Ed25519 signature, monotonically persists
/// `min_policy_generation` floor for `issuer_host_id` (`fsync` file + parent dir),
/// and refreshes issuer epoch freshness.
#[allow(clippy::too_many_arguments)]
pub fn invalidate_policy_generation(
    cfg: &EngramConfig,
    state_dir: &Path,
    gen_store: &mut PolicyGenerationStore,
    issuer_host_id: HostId,
    issuer_pubkey: &str,
    min_generation: u64,
    issued_at: &Timestamp,
    ed25519_sig: &str,
    now_secs: i64,
) -> Result<u64, AuthzError> {
    let (_, issuer) = cfg
        .issuer_by_host_id(issuer_host_id)
        .ok_or_else(|| AuthzError::new(ErrorCode::Unauthenticated, "unknown issuer_host_id"))?;
    let bytes = policy_invalidation_signing_bytes(
        &issuer_host_id,
        issuer_pubkey,
        min_generation,
        issued_at,
    );
    verify_issuer_ed25519(issuer, issuer_pubkey, ed25519_sig, &bytes)?;
    let persisted = gen_store.persist_floor(state_dir, issuer_host_id, min_generation)?;
    gen_store.mark_fresh(issuer_host_id, now_secs, issuer.max_assertion_ttl_secs);
    Ok(persisted)
}

/// Verifies an `IssuerHeartbeat` signature, advances floor if higher, and refreshes issuer epoch.
#[allow(clippy::too_many_arguments)]
pub fn record_issuer_heartbeat(
    cfg: &EngramConfig,
    state_dir: &Path,
    gen_store: &mut PolicyGenerationStore,
    issuer_host_id: HostId,
    issuer_pubkey: &str,
    policy_generation: u64,
    issued_at: &Timestamp,
    ed25519_sig: &str,
    now_secs: i64,
) -> Result<u64, AuthzError> {
    let (_, issuer) = cfg
        .issuer_by_host_id(issuer_host_id)
        .ok_or_else(|| AuthzError::new(ErrorCode::Unauthenticated, "unknown issuer_host_id"))?;
    let bytes = synapse::engram::issuer_heartbeat_signing_bytes(
        &issuer_host_id,
        issuer_pubkey,
        policy_generation,
        issued_at,
    );
    verify_issuer_ed25519(issuer, issuer_pubkey, ed25519_sig, &bytes)?;
    let current = gen_store.min_generation(issuer_host_id);
    let floor = if policy_generation > current {
        gen_store.persist_floor(state_dir, issuer_host_id, policy_generation)?
    } else {
        current
    };
    gen_store.mark_fresh(issuer_host_id, now_secs, issuer.max_assertion_ttl_secs);
    Ok(floor)
}
