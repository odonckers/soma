//! Durable single-use onboarding invite store (`<state_dir>/invites.json`, `0600`).
//!
//! Stores only `secret_sha256` (never plaintext `spt_` secrets) alongside committed
//! `UUIDv5(sender_host_id, command_id)` redemption receipts for idempotent retry and
//! post-revocation receipt-only recovery (`SOMA-SPEC-ONBOARDING` §2.3–2.4).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use synapse::ids::{CommandId, HostId, SERVER_COMMAND_NAMESPACE, Timestamp};
use synapse::somad::AuthorizedGrantSummary;
use uuid::Uuid;

use crate::fs_util::{
    AtomicWriteError, hex_encode, read_json_optional, sha256_hex, write_json_atomic_staged,
};

/// Durable invite record stored in `<state_dir>/invites.json` (`0600`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteRecord {
    pub invite_id: Uuid,
    pub alias_hint: Option<String>,
    pub endpoint: String,
    /// SHA-256 hex digest of the `spt_<64-hex>` one-time secret (never plaintext).
    pub secret_sha256: String,
    pub preapproved_circles: Vec<String>,
    pub preapproved_grants: AuthorizedGrantSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_space_hint: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_invitee: Option<Uuid>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub consumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_id: Option<Uuid>,
}

/// Immutable committed redemption receipt keyed by `UUIDv5(sender_host_id, command_id)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteReceiptRecord {
    pub dedup_id: Uuid,
    pub invite_id: Uuid,
    pub sender_host_id: HostId,
    pub sender_ed25519_pubkey_sha256: String,
    pub enrollment_id: Uuid,
    pub receipt_grant_revision: u64,
    pub committed_at: Timestamp,
    pub request_digest_sha256: String,
    #[serde(default)]
    pub pending_engram_ack: bool,
    #[serde(default)]
    pub pending_epoch_bump: bool,
}

/// Durable idempotency record for `CreateInvite` stored atomically inside `invites.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateInviteCommandRecord {
    pub invite_id: Uuid,
    pub request_digest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    pub policy_generation: u64,
}

/// Durable idempotency record for `RevokeInvite` stored atomically inside `invites.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeInviteCommandRecord {
    pub invite_id: Uuid,
    pub request_digest_sha256: String,
    pub policy_generation: u64,
    #[serde(default)]
    pub pending_engram_ack: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct InviteStoreData {
    #[serde(default)]
    invites: BTreeMap<Uuid, InviteRecord>,
    #[serde(default)]
    receipts: BTreeMap<Uuid, InviteReceiptRecord>,
    #[serde(default)]
    create_commands: BTreeMap<Uuid, CreateInviteCommandRecord>,
    #[serde(default)]
    revoke_commands: BTreeMap<Uuid, RevokeInviteCommandRecord>,
}

/// Error returned when an atomic invite redemption commit fails.
#[derive(Debug)]
pub enum CommitRedemptionError {
    NotFound,
    AlreadyConsumedOrRevoked,
    DuplicateCommandId,
    Io(std::io::Error),
}

impl From<std::io::Error> for CommitRedemptionError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Atomic file-backed invite and receipt store (`<state_dir>/invites.json`).
#[derive(Debug, Clone)]
pub struct InviteStore {
    path: PathBuf,
    data: InviteStoreData,
}

impl InviteStore {
    /// Opens `<state_dir>/invites.json` or initializes an empty store.
    pub fn open(state_dir: &Path) -> std::io::Result<Self> {
        let path = state_dir.join("invites.json");
        let data = read_json_optional(&path)?.unwrap_or_default();
        Ok(Self { path, data })
    }

    fn persist(&self) -> Result<(), AtomicWriteError> {
        write_json_atomic_staged(&self.path, &self.data)
    }

    /// Computes the server-scoped `UUIDv5` deduplication key for a peer's `RedeemInvite`.
    pub fn dedup_id(sender_host_id: HostId, command_id: CommandId) -> Uuid {
        let mut bytes = Vec::with_capacity(32);
        bytes.extend_from_slice(sender_host_id.as_uuid().as_bytes());
        bytes.extend_from_slice(command_id.as_uuid().as_bytes());
        Uuid::new_v5(&SERVER_COMMAND_NAMESPACE, &bytes)
    }

    /// Returns `true` if `(principal, command_id)` is already recorded by any invite operation
    /// (`CreateInvite`, `RevokeInvite`, or `AcceptInvite` receipt).
    pub fn has_command_key(&self, principal: Uuid, command_id: CommandId) -> bool {
        let key = Self::dedup_id(HostId::from_uuid(principal), command_id);
        self.data.create_commands.contains_key(&key)
            || self.data.revoke_commands.contains_key(&key)
            || self.data.receipts.contains_key(&key)
    }

    /// Returns `true` if `(principal, command_id)` is already used by `CreateInvite` or `RevokeInvite`.
    pub fn has_create_or_revoke_command(&self, principal: Uuid, command_id: CommandId) -> bool {
        let key = Self::dedup_id(HostId::from_uuid(principal), command_id);
        self.data.create_commands.contains_key(&key) || self.data.revoke_commands.contains_key(&key)
    }

    /// Clears `pending_engram_ack` on a committed `RevokeInvite` command record atomically.
    pub fn mark_revoke_engram_acked(
        &mut self,
        principal: Uuid,
        command_id: CommandId,
    ) -> std::io::Result<()> {
        let key = Self::dedup_id(HostId::from_uuid(principal), command_id);
        if let Some(rec) = self.data.revoke_commands.get_mut(&key)
            && rec.pending_engram_ack
        {
            rec.pending_engram_ack = false;
            if let Err(err) = self.persist() {
                if matches!(err, AtomicWriteError::BeforeRename(_))
                    && let Some(rec) = self.data.revoke_commands.get_mut(&key)
                {
                    rec.pending_engram_ack = true;
                }
                return Err(err.into_io());
            }
        }
        Ok(())
    }

    /// Looks up a previously committed `CreateInvite` command by `(principal, command_id)`.
    /// Also rejects reuse of a `RevokeInvite` command ID with `ErrorCode::CommandIdTaken`.
    pub fn check_create_command(
        &self,
        principal: Uuid,
        command_id: CommandId,
        request_digest_sha256: &str,
    ) -> Result<Option<CreateInviteCommandRecord>, synapse::error::ErrorCode> {
        let key = Self::dedup_id(HostId::from_uuid(principal), command_id);
        if self.data.revoke_commands.contains_key(&key) {
            return Err(synapse::error::ErrorCode::CommandIdTaken);
        }
        if let Some(existing) = self.data.create_commands.get(&key) {
            if existing.request_digest_sha256 == request_digest_sha256 {
                return Ok(Some(existing.clone()));
            }
            return Err(synapse::error::ErrorCode::CommandIdTaken);
        }
        Ok(None)
    }

    /// Looks up a previously committed `RevokeInvite` command by `(principal, command_id)`.
    /// Also rejects reuse of a `CreateInvite` command ID with `ErrorCode::CommandIdTaken`.
    pub fn check_revoke_command(
        &self,
        principal: Uuid,
        command_id: CommandId,
        request_digest_sha256: &str,
    ) -> Result<Option<RevokeInviteCommandRecord>, synapse::error::ErrorCode> {
        let key = Self::dedup_id(HostId::from_uuid(principal), command_id);
        if self.data.create_commands.contains_key(&key) {
            return Err(synapse::error::ErrorCode::CommandIdTaken);
        }
        if let Some(existing) = self.data.revoke_commands.get(&key) {
            if existing.request_digest_sha256 == request_digest_sha256 {
                return Ok(Some(existing.clone()));
            }
            return Err(synapse::error::ErrorCode::CommandIdTaken);
        }
        Ok(None)
    }

    /// Atomically marks an invite revoked AND persists its `revoke_commands` dedup record.
    pub fn revoke_with_command(
        &mut self,
        principal: Uuid,
        command_id: CommandId,
        request_digest_sha256: String,
        invite_id: Uuid,
        policy_generation: u64,
        pending_engram_ack: bool,
    ) -> std::io::Result<bool> {
        let Some(rec) = self.data.invites.get_mut(&invite_id) else {
            return Ok(false);
        };
        let was_revoked = rec.revoked;
        rec.revoked = true;
        let key = Self::dedup_id(HostId::from_uuid(principal), command_id);
        self.data.revoke_commands.insert(
            key,
            RevokeInviteCommandRecord {
                invite_id,
                request_digest_sha256,
                policy_generation,
                pending_engram_ack,
            },
        );
        if let Err(err) = self.persist() {
            if matches!(err, AtomicWriteError::BeforeRename(_)) {
                if let Some(rec) = self.data.invites.get_mut(&invite_id) {
                    rec.revoked = was_revoked;
                }
                self.data.revoke_commands.remove(&key);
            }
            return Err(err.into_io());
        }
        Ok(true)
    }

    /// Creates a new invite AND persists its `create_commands` dedup record atomically in
    /// `invites.json` (never persisting plaintext `spt_` secrets).
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_command(
        &mut self,
        principal: Uuid,
        command_id: CommandId,
        request_digest_sha256: String,
        policy_generation: u64,
        alias_hint: Option<String>,
        endpoint: String,
        preapproved_circles: Vec<String>,
        preapproved_grants: AuthorizedGrantSummary,
        default_space_hint: Option<Uuid>,
        expires_at: Option<Timestamp>,
        bound_invitee: Option<Uuid>,
    ) -> std::io::Result<(InviteRecord, String)> {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let spt_secret = format!("spt_{}", hex_encode(&raw));
        let secret_sha256 = sha256_hex(spt_secret.as_bytes());
        let record = InviteRecord {
            invite_id: Uuid::now_v7(),
            alias_hint,
            endpoint,
            secret_sha256,
            preapproved_circles,
            preapproved_grants,
            default_space_hint,
            expires_at: expires_at.clone(),
            bound_invitee,
            revoked: false,
            consumed: false,
            enrollment_id: None,
        };
        let key = Self::dedup_id(HostId::from_uuid(principal), command_id);
        self.data.invites.insert(record.invite_id, record.clone());
        self.data.create_commands.insert(
            key,
            CreateInviteCommandRecord {
                invite_id: record.invite_id,
                request_digest_sha256,
                expires_at,
                policy_generation,
            },
        );
        if let Err(err) = self.persist() {
            if matches!(err, AtomicWriteError::BeforeRename(_)) {
                self.data.invites.remove(&record.invite_id);
                self.data.create_commands.remove(&key);
            }
            return Err(err.into_io());
        }
        Ok((record, spt_secret))
    }

    /// Creates a new invite, persisting only `secret_sha256`, and returns `(record, spt_secret)`.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &mut self,
        alias_hint: Option<String>,
        endpoint: String,
        preapproved_circles: Vec<String>,
        preapproved_grants: AuthorizedGrantSummary,
        default_space_hint: Option<Uuid>,
        expires_at: Option<Timestamp>,
        bound_invitee: Option<Uuid>,
    ) -> std::io::Result<(InviteRecord, String)> {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let spt_secret = format!("spt_{}", hex_encode(&raw));
        let secret_sha256 = sha256_hex(spt_secret.as_bytes());
        let record = InviteRecord {
            invite_id: Uuid::now_v7(),
            alias_hint,
            endpoint,
            secret_sha256,
            preapproved_circles,
            preapproved_grants,
            default_space_hint,
            expires_at,
            bound_invitee,
            revoked: false,
            consumed: false,
            enrollment_id: None,
        };
        self.data.invites.insert(record.invite_id, record.clone());
        if let Err(err) = self.persist() {
            if matches!(err, AtomicWriteError::BeforeRename(_)) {
                self.data.invites.remove(&record.invite_id);
            }
            return Err(err.into_io());
        }
        Ok((record, spt_secret))
    }

    /// Marks an invite revoked and persists atomically.
    pub fn revoke(&mut self, invite_id: Uuid) -> std::io::Result<bool> {
        let Some(rec) = self.data.invites.get_mut(&invite_id) else {
            return Ok(false);
        };
        let prev = rec.revoked;
        rec.revoked = true;
        if let Err(err) = self.persist() {
            if matches!(err, AtomicWriteError::BeforeRename(_))
                && let Some(rec) = self.data.invites.get_mut(&invite_id)
            {
                rec.revoked = prev;
            }
            return Err(err.into_io());
        }
        Ok(true)
    }

    /// Looks up an invite by ID.
    pub fn get(&self, invite_id: Uuid) -> Option<&InviteRecord> {
        self.data.invites.get(&invite_id)
    }

    /// Looks up a committed receipt by `(sender_host_id, command_id)`.
    pub fn get_receipt(
        &self,
        sender_host_id: HostId,
        command_id: CommandId,
    ) -> Option<&InviteReceiptRecord> {
        let id = Self::dedup_id(sender_host_id, command_id);
        self.data.receipts.get(&id)
    }

    /// Atomically verifies the invite is unconsumed/unrevoked and the dedup key is unused,
    /// then marks the invite consumed and records its committed receipt.
    pub fn commit_redemption(
        &mut self,
        invite_id: Uuid,
        receipt: InviteReceiptRecord,
    ) -> Result<(), CommitRedemptionError> {
        if self.data.receipts.contains_key(&receipt.dedup_id) {
            return Err(CommitRedemptionError::DuplicateCommandId);
        }
        let rec = self
            .data
            .invites
            .get_mut(&invite_id)
            .ok_or(CommitRedemptionError::NotFound)?;
        if rec.revoked || rec.consumed {
            return Err(CommitRedemptionError::AlreadyConsumedOrRevoked);
        }
        let prev_consumed = rec.consumed;
        let prev_enrollment = rec.enrollment_id;
        let dedup_id = receipt.dedup_id;
        rec.consumed = true;
        rec.enrollment_id = Some(receipt.enrollment_id);
        self.data.receipts.insert(dedup_id, receipt);
        if let Err(err) = self.persist() {
            if matches!(err, AtomicWriteError::BeforeRename(_)) {
                if let Some(rec) = self.data.invites.get_mut(&invite_id) {
                    rec.consumed = prev_consumed;
                    rec.enrollment_id = prev_enrollment;
                }
                self.data.receipts.remove(&dedup_id);
            }
            return Err(CommitRedemptionError::Io(err.into_io()));
        }
        Ok(())
    }

    /// Marks a committed receipt's epoch bump completed and persists atomically.
    pub fn mark_epoch_bumped(&mut self, dedup_id: Uuid) -> std::io::Result<()> {
        if let Some(receipt) = self.data.receipts.get_mut(&dedup_id)
            && receipt.pending_epoch_bump
        {
            receipt.pending_epoch_bump = false;
            if let Err(err) = self.persist() {
                if matches!(err, AtomicWriteError::BeforeRename(_))
                    && let Some(receipt) = self.data.receipts.get_mut(&dedup_id)
                {
                    receipt.pending_epoch_bump = true;
                }
                return Err(err.into_io());
            }
        }
        Ok(())
    }

    /// Marks a committed receipt's Engram invalidation acknowledged and persists atomically.
    pub fn mark_engram_acked(&mut self, dedup_id: Uuid) -> std::io::Result<()> {
        if let Some(receipt) = self.data.receipts.get_mut(&dedup_id)
            && receipt.pending_engram_ack
        {
            receipt.pending_engram_ack = false;
            if let Err(err) = self.persist() {
                if matches!(err, AtomicWriteError::BeforeRename(_))
                    && let Some(receipt) = self.data.receipts.get_mut(&dedup_id)
                {
                    receipt.pending_engram_ack = true;
                }
                return Err(err.into_io());
            }
        }
        Ok(())
    }

    /// Marks the enrollment bound to `invite_id` as revoked (persisted atomically).
    pub fn revoke_by_enrollment(&mut self, enrollment_id: Uuid) -> std::io::Result<bool> {
        let mut changed = Vec::new();
        for (id, rec) in &mut self.data.invites {
            if rec.enrollment_id == Some(enrollment_id) && !rec.revoked {
                rec.revoked = true;
                changed.push(*id);
            }
        }
        if !changed.is_empty()
            && let Err(err) = self.persist()
        {
            if matches!(err, AtomicWriteError::BeforeRename(_)) {
                for id in changed {
                    if let Some(rec) = self.data.invites.get_mut(&id) {
                        rec.revoked = false;
                    }
                }
            }
            return Err(err.into_io());
        }
        Ok(!changed.is_empty())
    }
}
