//! `engramd` RPC dispatcher, subscription hub, Unix/mTLS TCP listeners, and `stdio` transport.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use synapse::engram::{
    DataClassification, DocScopeQuery, EngramClientFrame, EngramEvent, EngramRequest,
    EngramResponse, EngramServerFrame, EngramSnapshot, EngramSubscriptionTarget, MemoryKind,
    MemoryRecallHit, VaultId, VaultKind, VaultPerm,
};
use synapse::envelopes::{
    EventEnvelope, PongFrame, ResponseEnvelope, ResyncFrame, SnapshotEnvelope, SubscribedAck,
    UnsubscribedAck,
};
use synapse::error::{ErrorCode, ErrorFrame};
use synapse::framing::{FrameDecoder, MAX_FRAME_BYTES, MAX_HELLO_BYTES, encode_frame};
use synapse::handshake::{
    Capability, ClientAuth, ClientHello, DEFAULT_HEARTBEAT_MS, FrameLimits, ServerHello,
    ServerIdentity, ServiceKind, VisibilityGrantSummary, WIRE_MAJOR, negotiate_capabilities,
    validate_handshake,
};
use synapse::ids::{HostId, MemoryId, MountId, RequestId, Sequence, SubscriptionId};
use synapse::replay::{ResyncReason, ServerResumePlan, evaluate_server_resume};
use synapse::visibility::{ConnectionRole, Origin, Principal, PrincipalSubject};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Mutex, broadcast, watch};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use crate::authz::{
    EffectiveScope, PolicyGenerationStore, RecordAudience, RecordStatus, WritebackDecision,
    admit_record, evaluate_writeback_gate, intersect_vault_list_scope, intersect_vault_scope,
    invalidate_policy_generation, record_issuer_heartbeat,
};
use crate::config::{
    EngramConfig, EngramMode, OwnerIdentity, load_or_create_owner_identity, sha256_hex,
};
use crate::index::IndexManager;
use crate::memory_model::{
    compute_goal_bias, format_supersession_change, initial_stability, rank_score, retrievability,
    run_dream_consolidation, should_demote_skill,
};
use crate::priming_engine::run_prime;
use crate::store::docs::DocStore;
use crate::store::minds::{MemoryFrontMatter, MindStore, StoredMemory};
use crate::store::{CommandLedger, EventLog, StoreError, StoreLock, StoredEvent};
use crate::time::{now_timestamp, now_unix_secs};

/// Broadcast item emitted to live subscriptions.
#[derive(Debug, Clone)]
enum BroadcastItem {
    Event(Box<StoredEvent>),
    VisibilityRevoked,
}

/// Core mutable daemon state guarded by a single async mutex.
pub struct EngramCore {
    pub config: EngramConfig,
    pub state_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub instance_id: String,
    pub owner: Option<OwnerIdentity>,
    pub gen_store: PolicyGenerationStore,
    pub ledger: CommandLedger,
    pub event_log: EventLog,
    pub doc_store: DocStore,
    pub mind_store: MindStore,
    pub index_mgr: IndexManager,
    _lock: StoreLock,
    events_tx: broadcast::Sender<BroadcastItem>,
}

/// Shared handle to a running `engramd` core.
#[derive(Clone)]
pub struct EngramHandle {
    pub core: Arc<Mutex<EngramCore>>,
}

impl EngramCore {
    /// Opens an `engramd` state directory with split XDG `(state_dir, data_dir, cache_dir)`.
    pub fn open_split(
        config: EngramConfig,
        state_dir: PathBuf,
        data_dir: PathBuf,
        cache_dir: PathBuf,
    ) -> Result<Self, StoreError> {
        let lock = StoreLock::acquire(&state_dir)?;
        let owner = if config.mode == EngramMode::Personal {
            Some(
                load_or_create_owner_identity(&state_dir)
                    .map_err(|e| StoreError::new(ErrorCode::Internal, e.0))?,
            )
        } else {
            None
        };
        let gen_store = PolicyGenerationStore::load(&state_dir)
            .map_err(|e| StoreError::new(e.code, e.message))?;
        let ledger = CommandLedger::load(&state_dir)?;
        let event_log = EventLog::load(&state_dir)?;
        let doc_store = DocStore::load(&state_dir)?;
        let mind_store = MindStore::load_split(&state_dir, &data_dir)?;
        let (events_tx, _) = broadcast::channel(1024);

        Ok(Self {
            config,
            state_dir,
            data_dir,
            cache_dir,
            instance_id: Uuid::now_v7().to_string(),
            owner,
            gen_store,
            ledger,
            event_log,
            doc_store,
            mind_store,
            index_mgr: IndexManager::default(),
            _lock: lock,
            events_tx,
        })
    }

    /// Opens an `engramd` state directory, acquires `store.lock`, and loads durable stores.
    pub fn open(config: EngramConfig, state_dir: PathBuf) -> Result<Self, StoreError> {
        let data_dir = if config.server.data_dir.is_some() {
            config.effective_data_dir()
        } else {
            state_dir.clone()
        };
        let cache_dir = if config.server.cache_dir.is_some() {
            config.effective_cache_dir()
        } else {
            state_dir.join("cache")
        };
        Self::open_split(config, state_dir, data_dir, cache_dir)
    }

    /// Rebuilds all disposable `.idx` caches from on-disk Markdown files (including terminology).
    pub fn reindex_all(&mut self) -> usize {
        let term_store = crate::store::terminology::TerminologyStore::new(self.data_dir.clone());
        let entries: Vec<(String, crate::config::VaultConfig)> = self
            .config
            .vaults
            .iter()
            .map(|(s, v)| (s.clone(), v.clone()))
            .collect();
        for (slug, vcfg) in &entries {
            let recs: Vec<&StoredMemory> = self.mind_store.vault_memories(vcfg.id);
            let terms = term_store.load_vault_terms(&self.config, slug, vcfg);
            let term_dir = vcfg.path.clone().or_else(|| {
                crate::store::terminology::managed_terminology_dir(&self.data_dir, vcfg)
            });
            self.index_mgr.rebuild_vault_with_terms_in_cache(
                &self.data_dir,
                &self.cache_dir,
                vcfg.id,
                &recs,
                &terms,
                term_dir.as_deref(),
            );
        }
        entries.len()
    }

    /// Runs per-audience dreaming consolidation across all mind vaults.
    pub fn dream_all(&mut self) -> Result<usize, StoreError> {
        let all: Vec<StoredMemory> = self.mind_store.all_memories().cloned().collect();
        self.apply_dream(&all)
    }

    /// Runs per-audience dreaming consolidation restricted to a single `mind`.
    pub fn dream_mind(
        &mut self,
        mind: &synapse::visibility::MindScope,
    ) -> Result<usize, StoreError> {
        let scoped: Vec<StoredMemory> = self
            .mind_store
            .all_memories()
            .filter(|m| &m.meta.mind == mind)
            .cloned()
            .collect();
        self.apply_dream(&scoped)
    }

    fn apply_dream(&mut self, records: &[StoredMemory]) -> Result<usize, StoreError> {
        let (count, _emitted, _rollback) = self.apply_dream_staged(records)?;
        Ok(count)
    }

    fn apply_dream_staged(
        &mut self,
        records: &[StoredMemory],
    ) -> Result<
        (
            usize,
            Vec<StoredEvent>,
            Vec<crate::store::minds::MemoryRollback>,
        ),
        StoreError,
    > {
        let refs: Vec<&StoredMemory> = records.iter().collect();
        let synthesized = run_dream_consolidation(&refs);
        let ev_ckpt = self.event_log.checkpoint();
        let mut written: Vec<crate::store::minds::MemoryRollback> =
            Vec::with_capacity(synthesized.len());
        let mut emitted: Vec<StoredEvent> = Vec::with_capacity(synthesized.len());
        for mem in synthesized {
            let vid = mem.meta.vault_id;
            let mid = mem.meta.id;
            let prev = self.mind_store.get(vid, mid).cloned();
            let saved = match self.mind_store.put(mem) {
                Ok(s) => s,
                Err(e) => {
                    let _ = self.event_log.rollback_to(ev_ckpt);
                    self.mind_store.restore_batch(written);
                    self.index_mgr.invalidate(vid);
                    return Err(e);
                }
            };
            written.push((vid, mid, prev));
            match self.append_event(EngramEvent::MemoryUpdated {
                memory: saved.to_wire(),
            }) {
                Ok(ev) => emitted.push(ev),
                Err(e) => {
                    let _ = self.event_log.rollback_to(ev_ckpt);
                    for (rvid, _, _) in &written {
                        self.index_mgr.invalidate(*rvid);
                    }
                    self.mind_store.restore_batch(written);
                    return Err(e);
                }
            }
            self.index_mgr.invalidate(vid);
        }
        Ok((written.len(), emitted, written))
    }

    fn commit_events_and_ledger(
        &mut self,
        command_id: synapse::ids::CommandId,
        p_hash: String,
        resp: EngramResponse,
        events: Vec<EngramEvent>,
    ) -> Result<EngramResponse, (ErrorCode, String)> {
        let ev_ckpt = self.event_log.checkpoint();
        let mut emitted = Vec::with_capacity(events.len());
        for ev in events {
            match self.append_event(ev) {
                Ok(stored) => emitted.push(stored),
                Err(e) => {
                    let _ = self.event_log.rollback_to(ev_ckpt);
                    return Err((e.code, e.message));
                }
            }
        }
        if let Err(e) = self
            .ledger
            .record(&self.state_dir, command_id, p_hash, resp.clone())
        {
            let _ = self.event_log.rollback_to(ev_ckpt);
            return Err((e.code, e.message));
        }
        self.publish_events(&emitted);
        Ok(resp)
    }

    fn append_event(&mut self, event: EngramEvent) -> Result<StoredEvent, StoreError> {
        self.event_log.append(event)
    }

    fn publish_events(&self, events: &[StoredEvent]) {
        for stored in events {
            let _ = self
                .events_tx
                .send(BroadcastItem::Event(Box::new(stored.clone())));
        }
    }

    fn offered_capabilities() -> BTreeSet<Capability> {
        BTreeSet::from([
            Capability::EngramDocGateway,
            Capability::EngramTerminologyGateway,
            Capability::EngramMountedDocs,
            Capability::EngramWorkspaceDocs,
            Capability::EngramTerminology,
            Capability::EngramMemories,
            Capability::EngramRecall,
            Capability::EngramPriming,
            Capability::EngramImportExport,
            Capability::EngramSupersede,
            Capability::EngramSpacedUse,
            Capability::EngramTriggers,
            Capability::EngramDream,
            Capability::EngramWorkingSelf,
            Capability::EngramActiveClock,
            Capability::EngramCursorReplay,
        ])
    }

    fn allowed_mounts_for(&self, scope: &EffectiveScope) -> BTreeSet<MountId> {
        self.config
            .vaults
            .values()
            .filter(|v| {
                v.kind == VaultKind::MountedDir && scope.has_vault_perms(v.id, &[VaultPerm::Read])
            })
            .map(|v| MountId::from_uuid(v.id.as_uuid()))
            .collect()
    }

    /// Verifies that a configured `workspace_docs` vault exists for `workspace_id` and that
    /// `scope` matches `workspace_id` and holds `required` permissions on that vault.
    fn authorize_workspace_vault(
        &self,
        scope: &EffectiveScope,
        workspace_id: synapse::ids::WorkspaceId,
        required: &[VaultPerm],
    ) -> Result<VaultId, (ErrorCode, String)> {
        if let Some(bound) = scope.workspace_id
            && bound != workspace_id
        {
            return Err((ErrorCode::NotFound, "workspace not found".to_owned()));
        }
        let Some(vcfg) =
            self.config.vaults.values().find(|v| {
                v.kind == VaultKind::WorkspaceDocs && v.workspace_id == Some(workspace_id)
            })
        else {
            return Err((ErrorCode::NotFound, "workspace not found".to_owned()));
        };
        if !scope.has_vault_perms(vcfg.id, required) {
            return Err((ErrorCode::NotFound, "workspace not found".to_owned()));
        }
        if required.contains(&VaultPerm::Write) && vcfg.read_only {
            return Err((
                ErrorCode::MountReadOnly,
                "workspace vault is read-only".to_owned(),
            ));
        }
        Ok(vcfg.id)
    }

    /// Resolves the active workspace for an existing document ID and enforces the
    /// configured `workspace_docs` vault permission (`Read` / `Write`) consistently
    /// across both bound scopes and the personal local owner.
    fn resolve_doc_workspace_for_action(
        &self,
        scope: &EffectiveScope,
        doc_id: synapse::ids::DocId,
        required: &[VaultPerm],
    ) -> Result<Option<synapse::ids::WorkspaceId>, (ErrorCode, String)> {
        if let Some(ws_id) = self.doc_store.workspace_id_for_doc(doc_id) {
            let _ = self.authorize_workspace_vault(scope, ws_id, required)?;
            return Ok(Some(ws_id));
        }
        Ok(scope.workspace_id)
    }

    /// Resolves the active workspace for an existing folder ID and enforces the
    /// configured `workspace_docs` vault permission (`Read` / `Write`) consistently
    /// across both bound scopes and the personal local owner.
    fn resolve_folder_workspace(
        &self,
        scope: &EffectiveScope,
        folder_id: synapse::ids::FolderId,
        required: &[VaultPerm],
    ) -> Result<Option<synapse::ids::WorkspaceId>, (ErrorCode, String)> {
        if let Some(ws_id) = self.doc_store.workspace_id_for_folder(folder_id) {
            let _ = self.authorize_workspace_vault(scope, ws_id, required)?;
            return Ok(Some(ws_id));
        }
        Ok(scope.workspace_id)
    }

    fn effective_doc_workspace(
        &self,
        scope: &EffectiveScope,
        requested: Option<synapse::ids::WorkspaceId>,
        required: &[VaultPerm],
    ) -> Result<Option<synapse::ids::WorkspaceId>, (ErrorCode, String)> {
        let ws_opt = match (scope.workspace_id, requested) {
            (Some(bound), Some(req)) if bound != req => {
                return Err((ErrorCode::NotFound, "document not found".to_owned()));
            }
            (Some(bound), _) => Some(bound),
            (None, Some(req)) if scope.is_local_owner => Some(req),
            (None, Some(_)) => {
                return Err((ErrorCode::NotFound, "document not found".to_owned()));
            }
            (None, None) => None,
        };
        if let Some(ws) = ws_opt {
            // Confirm vault grant exists for workspace_docs access.
            if self
                .config
                .vaults
                .values()
                .any(|v| v.kind == VaultKind::WorkspaceDocs && v.workspace_id == Some(ws))
            {
                let _ = self.authorize_workspace_vault(scope, ws, required)?;
                return Ok(Some(ws));
            }
            return Ok(None);
        }
        Ok(None)
    }

    fn subscription_is_visible(
        &self,
        scope: &EffectiveScope,
        target: &EngramSubscriptionTarget,
    ) -> bool {
        match target {
            EngramSubscriptionTarget::Docs { scope: qscope } => match qscope {
                DocScopeQuery::Mounted { mount_id, .. } => {
                    self.allowed_mounts_for(scope).contains(mount_id)
                }
                DocScopeQuery::Workspace { workspace_id, .. } => self
                    .authorize_workspace_vault(scope, *workspace_id, &[VaultPerm::Read])
                    .is_ok(),
                DocScopeQuery::AllAccessible { workspace_id } => {
                    let has_mount = !self.allowed_mounts_for(scope).is_empty();
                    let ws_ok = workspace_id.is_some_and(|ws| {
                        self.authorize_workspace_vault(scope, ws, &[VaultPerm::Read])
                            .is_ok()
                    });
                    has_mount || ws_ok
                }
            },
            EngramSubscriptionTarget::Memories { .. } => self.config.vaults.values().any(|v| {
                matches!(v.kind, VaultKind::AgentMind | VaultKind::SharedMind)
                    && scope.has_vault_perms(v.id, &[VaultPerm::Read])
            }),
            EngramSubscriptionTarget::Terminology { vault_id, .. } => {
                self.config.vaults.values().any(|v| {
                    v.effective_glossary_tier(self.config.mode).is_some()
                        && vault_id.is_none_or(|vid| vid == v.id)
                        && scope.has_vault_perms(v.id, &[VaultPerm::Read])
                })
            }
        }
    }

    #[allow(clippy::too_many_lines, clippy::collapsible_match)]
    fn event_matches_subscription(
        &self,
        scope: &EffectiveScope,
        target: &EngramSubscriptionTarget,
        event: &EngramEvent,
    ) -> bool {
        match (target, event) {
            (
                EngramSubscriptionTarget::Docs { scope: qscope },
                EngramEvent::DocUpdated { summary },
            ) => {
                if !self.doc_scope_matches_query(scope, qscope, &summary.scope) {
                    return false;
                }
                match &summary.scope {
                    synapse::visibility::DocumentScope::Workspace { visibility, .. } => {
                        crate::store::docs::DocStore::is_workspace_doc_visible(
                            visibility,
                            &scope.principal_id,
                            &scope.channel_viewers,
                        )
                    }
                    synapse::visibility::DocumentScope::Mounted { .. } => true,
                }
            }
            (
                EngramSubscriptionTarget::Docs { scope: qscope },
                EngramEvent::DocDeleted { scope: dscope, .. },
            ) => self.doc_scope_matches_query(scope, qscope, dscope),
            (
                EngramSubscriptionTarget::Docs { scope: qscope },
                EngramEvent::FolderUpdated { folder },
            ) => match qscope {
                DocScopeQuery::Workspace { workspace_id, .. }
                | DocScopeQuery::AllAccessible {
                    workspace_id: Some(workspace_id),
                } => {
                    *workspace_id == folder.workspace_id
                        && self
                            .authorize_workspace_vault(
                                scope,
                                folder.workspace_id,
                                &[VaultPerm::Read],
                            )
                            .is_ok()
                }
                _ => false,
            },
            (
                EngramSubscriptionTarget::Docs { scope: qscope },
                EngramEvent::FolderDeleted { workspace_id, .. },
            ) => match qscope {
                DocScopeQuery::Workspace {
                    workspace_id: qws, ..
                }
                | DocScopeQuery::AllAccessible {
                    workspace_id: Some(qws),
                } => {
                    qws == workspace_id
                        && self
                            .authorize_workspace_vault(scope, *workspace_id, &[VaultPerm::Read])
                            .is_ok()
                }
                _ => false,
            },
            (
                EngramSubscriptionTarget::Docs { scope: qscope },
                EngramEvent::DocCommentAdded { comment },
            ) => {
                let allowed = self.allowed_mounts_for(scope);
                self.doc_store
                    .get_doc(
                        &self.config,
                        comment.doc_id,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        scope.workspace_id,
                        &allowed,
                    )
                    .is_ok_and(|doc| self.doc_scope_matches_query(scope, qscope, &doc.scope))
            }
            (
                EngramSubscriptionTarget::Docs { scope: qscope },
                EngramEvent::MountChanged { mount },
            ) => match qscope {
                DocScopeQuery::Mounted { mount_id, .. } => {
                    *mount_id == mount.mount_id && self.allowed_mounts_for(scope).contains(mount_id)
                }
                DocScopeQuery::AllAccessible { .. } => {
                    self.allowed_mounts_for(scope).contains(&mount.mount_id)
                }
                DocScopeQuery::Workspace { .. } => false,
            },
            (
                EngramSubscriptionTarget::Memories { mind },
                EngramEvent::MemoryUpdated { memory },
            ) => {
                if &memory.mind != mind {
                    return false;
                }
                let Some(stored) = self.mind_store.find_by_id(memory.id) else {
                    return false;
                };
                let vmax = self
                    .config
                    .vault_by_id(stored.meta.vault_id)
                    .map_or(DataClassification::Internal, |(_, v)| v.max_classification);
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                admit_record(
                    scope,
                    &stored.auth_meta(),
                    &[VaultPerm::Read],
                    vmax,
                    &lookup,
                )
            }
            (
                EngramSubscriptionTarget::Memories { mind },
                EngramEvent::MemoryForgotten { mind: emind, .. },
            ) => emind == mind,
            (
                EngramSubscriptionTarget::Terminology {
                    vault_id: sub_vid,
                    workspace_id: sub_ws,
                },
                EngramEvent::TerminologyUpdated { vault_id, summary },
            ) => {
                if sub_vid.is_some_and(|v| v != *vault_id) {
                    return false;
                }
                let Some((_, vcfg)) = self.config.vault_by_id(*vault_id) else {
                    return false;
                };
                if let Some(ws) = sub_ws
                    && vcfg.kind == VaultKind::WorkspaceDocs
                    && vcfg.workspace_id != Some(*ws)
                {
                    return false;
                }
                let store = crate::store::terminology::TerminologyStore::new(
                    self.config.effective_data_dir(),
                );
                let Some(entry) = store.load_term_by_id(&self.config, *vault_id, summary.id) else {
                    return false;
                };
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                let meta = entry.auth_meta();
                admit_record(
                    scope,
                    &meta,
                    &[VaultPerm::Read],
                    vcfg.max_classification,
                    &lookup,
                ) || crate::authz::admit_candidate_for_review(
                    &self.config,
                    scope,
                    &meta,
                    0,
                    &lookup,
                )
            }
            (
                EngramSubscriptionTarget::Terminology {
                    vault_id: sub_vid, ..
                },
                EngramEvent::TerminologyDeleted { vault_id, .. },
            ) => {
                sub_vid.is_none_or(|v| v == *vault_id)
                    && scope.has_vault_perms(*vault_id, &[VaultPerm::Read])
            }
            _ => false,
        }
    }

    fn doc_scope_matches_query(
        &self,
        scope: &EffectiveScope,
        query: &DocScopeQuery,
        doc_scope: &synapse::visibility::DocumentScope,
    ) -> bool {
        match (query, doc_scope) {
            (
                DocScopeQuery::Mounted { mount_id, prefix },
                synapse::visibility::DocumentScope::Mounted {
                    mount_id: dm,
                    relative_path,
                },
            ) => {
                mount_id == dm
                    && self.allowed_mounts_for(scope).contains(dm)
                    && prefix
                        .as_ref()
                        .is_none_or(|p| relative_path.as_str().starts_with(p.as_str()))
            }
            (
                DocScopeQuery::Workspace {
                    workspace_id,
                    folder_id,
                },
                synapse::visibility::DocumentScope::Workspace {
                    workspace_id: dw,
                    folder_id: df,
                    ..
                },
            ) => {
                workspace_id == dw
                    && (folder_id.is_none() || folder_id == df)
                    && self
                        .authorize_workspace_vault(scope, *dw, &[VaultPerm::Read])
                        .is_ok()
            }
            (
                DocScopeQuery::AllAccessible { .. },
                synapse::visibility::DocumentScope::Mounted { mount_id, .. },
            ) => self.allowed_mounts_for(scope).contains(mount_id),
            (
                DocScopeQuery::AllAccessible { workspace_id },
                synapse::visibility::DocumentScope::Workspace {
                    workspace_id: dw, ..
                },
            ) => {
                *workspace_id == Some(*dw)
                    && self
                        .authorize_workspace_vault(scope, *dw, &[VaultPerm::Read])
                        .is_ok()
            }
            _ => false,
        }
    }

    fn writable_mounts_for(&self, scope: &EffectiveScope) -> BTreeSet<MountId> {
        self.config
            .vaults
            .values()
            .filter(|v| {
                v.kind == VaultKind::MountedDir
                    && !v.read_only
                    && scope.has_vault_perms(v.id, &[VaultPerm::Write])
            })
            .map(|v| MountId::from_uuid(v.id.as_uuid()))
            .collect()
    }

    fn default_vault_for_write(
        &self,
        explicit: Option<VaultId>,
        scope: &EffectiveScope,
    ) -> Option<VaultId> {
        if let Some(vid) = explicit {
            return Some(vid);
        }
        self.config
            .vaults
            .values()
            .find(|v| {
                matches!(v.kind, VaultKind::AgentMind | VaultKind::SharedMind)
                    && !v.read_only
                    && scope.has_vault_perms(v.id, &[VaultPerm::Write])
            })
            .map(|v| v.id)
    }

    fn origin_for(&self, scope: &EffectiveScope) -> Origin {
        let daemon = self.config.server.name.clone();
        let principal = if scope.principal_id.starts_with("person:") {
            let id = self
                .owner
                .as_ref()
                .map_or_else(synapse::ids::PersonId::new_v4, |o| o.owner_id);
            Principal {
                subject: PrincipalSubject::Person { id },
                display_name: Some(scope.principal_id.clone()),
            }
        } else {
            Principal {
                subject: PrincipalSubject::Bot {
                    id: synapse::ids::BotId::new_v4(),
                },
                display_name: Some(scope.principal_id.clone()),
            }
        };
        Origin::new(scope.principal_id.clone(), principal, daemon, Vec::new())
    }

    /// Dispatches a single typed [`EngramRequest`] under `scope`.
    #[allow(clippy::too_many_lines)]
    pub fn dispatch(
        &mut self,
        scope: &EffectiveScope,
        request: EngramRequest,
    ) -> Result<EngramResponse, (ErrorCode, String)> {
        let now_secs = now_unix_secs();
        match request {
            EngramRequest::Health => Ok(EngramResponse::Health {
                status: if self.gen_store.is_offline_fail_closed() {
                    "degraded_fail_closed".to_owned()
                } else {
                    "ok".to_owned()
                },
                server_name: self.config.server.name.clone(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                policy_version: "1".to_owned(),
                vault_count: u32::try_from(self.config.vaults.len()).unwrap_or(u32::MAX),
                min_policy_generations: self.gen_store.floors(),
            }),

            EngramRequest::InvalidatePolicyGeneration {
                command_id,
                issuer_host_id,
                issuer_pubkey,
                min_generation,
                issued_at,
                ed25519_sig,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "InvalidatePolicyGeneration",
                    &(&issuer_host_id, min_generation, &issued_at),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let persisted = invalidate_policy_generation(
                    &self.config,
                    &self.state_dir,
                    &mut self.gen_store,
                    issuer_host_id,
                    &issuer_pubkey,
                    min_generation,
                    &issued_at,
                    &ed25519_sig,
                    now_secs,
                )
                .map_err(|e| (e.code, e.message))?;
                let _ = self.events_tx.send(BroadcastItem::VisibilityRevoked);
                let resp = EngramResponse::PolicyGenerationInvalidated {
                    issuer_host_id,
                    min_generation: persisted,
                };
                self.ledger
                    .record(&self.state_dir, command_id, p_hash, resp.clone())
                    .map_err(|e| (e.code, e.message))?;
                Ok(resp)
            }

            EngramRequest::IssuerHeartbeat {
                issuer_host_id,
                issuer_pubkey,
                policy_generation,
                issued_at,
                ed25519_sig,
            } => {
                let floor = record_issuer_heartbeat(
                    &self.config,
                    &self.state_dir,
                    &mut self.gen_store,
                    issuer_host_id,
                    &issuer_pubkey,
                    policy_generation,
                    &issued_at,
                    &ed25519_sig,
                    now_secs,
                )
                .map_err(|e| (e.code, e.message))?;
                Ok(EngramResponse::IssuerHeartbeatAck {
                    issuer_host_id,
                    min_policy_generation: floor,
                })
            }

            EngramRequest::MountList => {
                let allowed = self.allowed_mounts_for(scope);
                let mounts = self.doc_store.list_mounts(&self.config, Some(&allowed));
                Ok(EngramResponse::Mounts { mounts })
            }

            EngramRequest::VaultList => {
                let mut vaults = Vec::new();
                for (slug, vcfg) in &self.config.vaults {
                    let effective_perms = if scope.is_local_owner {
                        let all = BTreeSet::from([
                            VaultPerm::Read,
                            VaultPerm::Prime,
                            VaultPerm::Write,
                            VaultPerm::Admin,
                        ]);
                        synapse::engram::normalize_vault_perms(&all, vcfg.read_only)
                    } else {
                        scope.perms_for(vcfg.id)
                    };
                    if effective_perms.is_empty() {
                        continue;
                    }
                    let mount_id = (vcfg.kind == VaultKind::MountedDir)
                        .then(|| MountId::from_uuid(vcfg.id.as_uuid()));
                    let write_policy = match vcfg.write_policy {
                        crate::config::WritePolicy::AutoWithinAudience => "auto_within_audience",
                        crate::config::WritePolicy::RequireApproval => "require_approval",
                    };
                    vaults.push(synapse::engram::EngramVaultSummary {
                        vault_id: vcfg.id,
                        slug: slug.clone(),
                        display_name: slug.clone(),
                        vault_kind: vcfg.kind,
                        mount_id,
                        workspace_id: vcfg.workspace_id,
                        read_only: vcfg.read_only,
                        indexed: vcfg.indexed,
                        effective_perms,
                        max_classification: vcfg.max_classification,
                        write_policy: write_policy.to_owned(),
                    });
                }
                Ok(EngramResponse::Vaults {
                    server_id: self.config.server.id,
                    vaults,
                })
            }

            EngramRequest::DocList { query } => {
                let allowed = self.allowed_mounts_for(scope);
                let docs = self.doc_store.list_docs(
                    &self.config,
                    &query,
                    &scope.principal_id,
                    &scope.channel_viewers,
                    scope.workspace_id,
                    &allowed,
                );
                Ok(EngramResponse::DocSummaries { docs })
            }

            EngramRequest::DocGet {
                doc_id,
                active_workspace,
            } => {
                let allowed = self.allowed_mounts_for(scope);
                let ws =
                    self.effective_doc_workspace(scope, active_workspace, &[VaultPerm::Read])?;
                let doc = self
                    .doc_store
                    .get_doc(
                        &self.config,
                        doc_id,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        ws,
                        &allowed,
                    )
                    .map_err(|e| (e.code, e.message))?;
                Ok(EngramResponse::Doc { doc })
            }

            EngramRequest::DocSearch {
                scope: qscope,
                query,
                limit,
            } => {
                let allowed = self.allowed_mounts_for(scope);
                let hits = self.doc_store.search_docs(
                    &self.config,
                    &qscope,
                    &query,
                    limit,
                    &scope.principal_id,
                    &scope.channel_viewers,
                    scope.workspace_id,
                    &allowed,
                );
                Ok(EngramResponse::DocSearchHits { hits })
            }

            EngramRequest::DocCreate {
                command_id,
                scope: doc_scope,
                title,
                markdown_body,
                front_matter,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "DocCreate",
                    &(&doc_scope, &title, &markdown_body, &front_matter),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let allowed = self.allowed_mounts_for(scope);
                let writable = self.writable_mounts_for(scope);
                let active_ws = match &doc_scope {
                    synapse::visibility::DocumentScope::Workspace { workspace_id, .. } => {
                        let _ = self.authorize_workspace_vault(
                            scope,
                            *workspace_id,
                            &[VaultPerm::Read, VaultPerm::Write],
                        )?;
                        Some(*workspace_id)
                    }
                    synapse::visibility::DocumentScope::Mounted { .. } => scope.workspace_id,
                };
                let ev_ckpt = self.event_log.checkpoint();
                let (doc, guard) = self
                    .doc_store
                    .create_doc_tracked(
                        &self.config,
                        doc_scope,
                        title,
                        markdown_body,
                        front_matter,
                        &scope.principal_id,
                        active_ws,
                        &writable,
                        &allowed,
                    )
                    .map_err(|e| (e.code, e.message))?;
                let summary = synapse::engram::DocSummary {
                    doc_id: doc.doc_id,
                    scope: doc.scope.clone(),
                    title: doc.title.clone(),
                    revision: doc.revision,
                    content_sha256: doc.content_sha256.clone(),
                    updated_at: doc.updated_at.clone(),
                    updated_by: doc.updated_by.clone(),
                };
                let emitted = match self.append_event(EngramEvent::DocUpdated { summary }) {
                    Ok(ev) => ev,
                    Err(e) => {
                        self.doc_store.rollback_created_doc(&self.config, guard);
                        return Err((e.code, e.message));
                    }
                };
                let resp = EngramResponse::Doc { doc };
                if let Err(e) =
                    self.ledger
                        .record(&self.state_dir, command_id, p_hash, resp.clone())
                {
                    let _ = self.event_log.rollback_to(ev_ckpt);
                    self.doc_store.rollback_created_doc(&self.config, guard);
                    return Err((e.code, e.message));
                }
                self.publish_events(&[emitted]);
                Ok(resp)
            }

            EngramRequest::DocEdit {
                command_id,
                doc_id,
                base_revision,
                old_text,
                new_text,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "DocEdit",
                    &(&doc_id, base_revision, &old_text, &new_text),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let allowed = self.allowed_mounts_for(scope);
                let writable = self.writable_mounts_for(scope);
                let active_ws = self.resolve_doc_workspace_for_action(
                    scope,
                    doc_id,
                    &[VaultPerm::Read, VaultPerm::Write],
                )?;
                let existing = self
                    .doc_store
                    .get_doc(
                        &self.config,
                        doc_id,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &allowed,
                    )
                    .map_err(|e| (e.code, e.message))?;
                if !existing.markdown_body.contains(&old_text) {
                    return Err((
                        ErrorCode::Malformed,
                        "old_text not found in document".to_owned(),
                    ));
                }
                let updated_body = existing.markdown_body.replacen(&old_text, &new_text, 1);
                let prev_db = self.doc_store.snapshot_db();
                let prev_sidecar = self
                    .doc_store
                    .snapshot_sidecar(doc_id)
                    .map_err(|e| (e.code, e.message))?;
                let prev_mounted = self
                    .doc_store
                    .snapshot_mounted_file(&self.config, &existing.scope);
                let doc = self
                    .doc_store
                    .update_doc(
                        &self.config,
                        doc_id,
                        base_revision,
                        None,
                        updated_body,
                        existing.front_matter,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &writable,
                        &allowed,
                        "edited",
                    )
                    .map_err(|e| (e.code, e.message))?;
                let doc_scope = doc.scope.clone();
                let attempted_sha = doc.content_sha256.clone();
                let summary = synapse::engram::DocSummary {
                    doc_id: doc.doc_id,
                    scope: doc.scope.clone(),
                    title: doc.title.clone(),
                    revision: doc.revision,
                    content_sha256: doc.content_sha256.clone(),
                    updated_at: doc.updated_at.clone(),
                    updated_by: doc.updated_by.clone(),
                };
                let resp = EngramResponse::Doc { doc };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::DocUpdated { summary }],
                ) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        self.doc_store.restore_db(prev_db);
                        self.doc_store.restore_sidecar(doc_id, prev_sidecar);
                        self.doc_store.restore_mounted_file(
                            &self.config,
                            &doc_scope,
                            prev_mounted,
                            &attempted_sha,
                        );
                        Err(e)
                    }
                }
            }

            EngramRequest::DocUpdate {
                command_id,
                doc_id,
                base_revision,
                title,
                markdown_body,
                front_matter,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "DocUpdate",
                    &(
                        &doc_id,
                        base_revision,
                        &title,
                        &markdown_body,
                        &front_matter,
                    ),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let allowed = self.allowed_mounts_for(scope);
                let writable = self.writable_mounts_for(scope);
                let active_ws = self.resolve_doc_workspace_for_action(
                    scope,
                    doc_id,
                    &[VaultPerm::Read, VaultPerm::Write],
                )?;
                let prev_db = self.doc_store.snapshot_db();
                let prev_sidecar = self
                    .doc_store
                    .snapshot_sidecar(doc_id)
                    .map_err(|e| (e.code, e.message))?;
                let prev_mounted = self
                    .doc_store
                    .get_doc(
                        &self.config,
                        doc_id,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &allowed,
                    )
                    .ok()
                    .and_then(|d| self.doc_store.snapshot_mounted_file(&self.config, &d.scope));
                let doc = self
                    .doc_store
                    .update_doc(
                        &self.config,
                        doc_id,
                        base_revision,
                        title,
                        markdown_body,
                        front_matter,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &writable,
                        &allowed,
                        "updated",
                    )
                    .map_err(|e| (e.code, e.message))?;
                let doc_scope = doc.scope.clone();
                let attempted_sha = doc.content_sha256.clone();
                let summary = synapse::engram::DocSummary {
                    doc_id: doc.doc_id,
                    scope: doc.scope.clone(),
                    title: doc.title.clone(),
                    revision: doc.revision,
                    content_sha256: doc.content_sha256.clone(),
                    updated_at: doc.updated_at.clone(),
                    updated_by: doc.updated_by.clone(),
                };
                let resp = EngramResponse::Doc { doc };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::DocUpdated { summary }],
                ) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        self.doc_store.restore_db(prev_db);
                        self.doc_store.restore_sidecar(doc_id, prev_sidecar);
                        self.doc_store.restore_mounted_file(
                            &self.config,
                            &doc_scope,
                            prev_mounted,
                            &attempted_sha,
                        );
                        Err(e)
                    }
                }
            }

            EngramRequest::DocMove {
                command_id,
                doc_id,
                base_revision,
                target_scope,
            } => {
                let p_hash =
                    CommandLedger::hash_params("DocMove", &(&doc_id, base_revision, &target_scope));
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let active_ws = self.resolve_doc_workspace_for_action(
                    scope,
                    doc_id,
                    &[VaultPerm::Read, VaultPerm::Write],
                )?;
                let prev_db = self.doc_store.snapshot_db();
                let prev_sidecar = self
                    .doc_store
                    .snapshot_sidecar(doc_id)
                    .map_err(|e| (e.code, e.message))?;
                let doc = self
                    .doc_store
                    .move_doc(
                        doc_id,
                        base_revision,
                        target_scope,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                    )
                    .map_err(|e| (e.code, e.message))?;
                let summary = synapse::engram::DocSummary {
                    doc_id: doc.doc_id,
                    scope: doc.scope.clone(),
                    title: doc.title.clone(),
                    revision: doc.revision,
                    content_sha256: doc.content_sha256.clone(),
                    updated_at: doc.updated_at.clone(),
                    updated_by: doc.updated_by.clone(),
                };
                let resp = EngramResponse::Doc { doc };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::DocUpdated { summary }],
                ) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        self.doc_store.restore_db(prev_db);
                        self.doc_store.restore_sidecar(doc_id, prev_sidecar);
                        Err(e)
                    }
                }
            }

            EngramRequest::DocHistory { doc_id, limit } => {
                let allowed = self.allowed_mounts_for(scope);
                let active_ws =
                    self.resolve_doc_workspace_for_action(scope, doc_id, &[VaultPerm::Read])?;
                let entries = self
                    .doc_store
                    .doc_history(
                        &self.config,
                        doc_id,
                        limit,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &allowed,
                    )
                    .map_err(|e| (e.code, e.message))?;
                Ok(EngramResponse::DocHistory { entries })
            }

            EngramRequest::DocRestore {
                command_id,
                doc_id,
                base_revision,
                target_revision,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "DocRestore",
                    &(&doc_id, base_revision, target_revision),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let allowed = self.allowed_mounts_for(scope);
                let writable = self.writable_mounts_for(scope);
                let active_ws = self.resolve_doc_workspace_for_action(
                    scope,
                    doc_id,
                    &[VaultPerm::Read, VaultPerm::Write],
                )?;
                let prev_db = self.doc_store.snapshot_db();
                let prev_sidecar = self
                    .doc_store
                    .snapshot_sidecar(doc_id)
                    .map_err(|e| (e.code, e.message))?;
                let prev_mounted = self
                    .doc_store
                    .get_doc(
                        &self.config,
                        doc_id,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &allowed,
                    )
                    .ok()
                    .and_then(|d| self.doc_store.snapshot_mounted_file(&self.config, &d.scope));
                let doc = self
                    .doc_store
                    .restore_doc(
                        &self.config,
                        doc_id,
                        base_revision,
                        target_revision,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &writable,
                        &allowed,
                    )
                    .map_err(|e| (e.code, e.message))?;
                let doc_scope = doc.scope.clone();
                let attempted_sha = doc.content_sha256.clone();
                let summary = synapse::engram::DocSummary {
                    doc_id: doc.doc_id,
                    scope: doc.scope.clone(),
                    title: doc.title.clone(),
                    revision: doc.revision,
                    content_sha256: doc.content_sha256.clone(),
                    updated_at: doc.updated_at.clone(),
                    updated_by: doc.updated_by.clone(),
                };
                let resp = EngramResponse::Doc { doc };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::DocUpdated { summary }],
                ) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        self.doc_store.restore_db(prev_db);
                        self.doc_store.restore_sidecar(doc_id, prev_sidecar);
                        self.doc_store.restore_mounted_file(
                            &self.config,
                            &doc_scope,
                            prev_mounted,
                            &attempted_sha,
                        );
                        Err(e)
                    }
                }
            }

            EngramRequest::FolderList { workspace_id } => {
                let _ = self.authorize_workspace_vault(scope, workspace_id, &[VaultPerm::Read])?;
                Ok(EngramResponse::Folders {
                    folders: self
                        .doc_store
                        .list_folders(workspace_id, Some(workspace_id)),
                })
            }

            EngramRequest::FolderCreate {
                command_id,
                workspace_id,
                parent_folder_id,
                name,
                visibility,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "FolderCreate",
                    &(&workspace_id, &parent_folder_id, &name, &visibility),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let _ = self.authorize_workspace_vault(
                    scope,
                    workspace_id,
                    &[VaultPerm::Read, VaultPerm::Write],
                )?;
                let prev_db = self.doc_store.snapshot_db();
                let folder = self
                    .doc_store
                    .create_folder(
                        workspace_id,
                        parent_folder_id,
                        name,
                        visibility,
                        Some(workspace_id),
                    )
                    .map_err(|e| (e.code, e.message))?;
                let resp = EngramResponse::Folder {
                    folder: folder.clone(),
                };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::FolderUpdated { folder }],
                ) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        self.doc_store.restore_db(prev_db);
                        Err(e)
                    }
                }
            }

            EngramRequest::FolderRename {
                command_id,
                folder_id,
                base_revision,
                name,
            } => {
                let p_hash =
                    CommandLedger::hash_params("FolderRename", &(&folder_id, base_revision, &name));
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let active_ws = self.resolve_folder_workspace(
                    scope,
                    folder_id,
                    &[VaultPerm::Read, VaultPerm::Write],
                )?;
                let prev_db = self.doc_store.snapshot_db();
                let folder = self
                    .doc_store
                    .rename_folder(folder_id, base_revision, name, active_ws)
                    .map_err(|e| (e.code, e.message))?;
                let resp = EngramResponse::Folder {
                    folder: folder.clone(),
                };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::FolderUpdated { folder }],
                ) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        self.doc_store.restore_db(prev_db);
                        Err(e)
                    }
                }
            }

            EngramRequest::FolderDelete {
                command_id,
                folder_id,
                base_revision,
            } => {
                let p_hash =
                    CommandLedger::hash_params("FolderDelete", &(&folder_id, base_revision));
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let active_ws = self.resolve_folder_workspace(
                    scope,
                    folder_id,
                    &[VaultPerm::Read, VaultPerm::Write],
                )?;
                let prev_db = self.doc_store.snapshot_db();
                let workspace_id = self
                    .doc_store
                    .delete_folder(folder_id, base_revision, active_ws)
                    .map_err(|e| (e.code, e.message))?;
                let resp = EngramResponse::FolderDeleted { folder_id };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::FolderDeleted {
                        folder_id,
                        workspace_id,
                    }],
                ) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        self.doc_store.restore_db(prev_db);
                        Err(e)
                    }
                }
            }

            EngramRequest::DocCommentList { doc_id } => {
                let allowed = self.allowed_mounts_for(scope);
                let active_ws =
                    self.resolve_doc_workspace_for_action(scope, doc_id, &[VaultPerm::Read])?;
                let comments = self
                    .doc_store
                    .list_comments(
                        &self.config,
                        doc_id,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &allowed,
                    )
                    .map_err(|e| (e.code, e.message))?;
                Ok(EngramResponse::DocComments { comments })
            }

            EngramRequest::DocCommentAdd {
                command_id,
                doc_id,
                parent_comment_id,
                anchor,
                body,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "DocCommentAdd",
                    &(&doc_id, &parent_comment_id, &anchor, &body),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let allowed = self.allowed_mounts_for(scope);
                let active_ws = self.resolve_doc_workspace_for_action(
                    scope,
                    doc_id,
                    &[VaultPerm::Read, VaultPerm::Write],
                )?;
                let origin = self.origin_for(scope);
                let prev_sidecar = self
                    .doc_store
                    .snapshot_sidecar(doc_id)
                    .map_err(|e| (e.code, e.message))?;
                let comment = self
                    .doc_store
                    .add_comment(
                        &self.config,
                        doc_id,
                        parent_comment_id,
                        anchor,
                        origin,
                        body,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &allowed,
                    )
                    .map_err(|e| (e.code, e.message))?;
                let resp = EngramResponse::DocComment {
                    comment: comment.clone(),
                };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::DocCommentAdded { comment }],
                ) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        self.doc_store.restore_sidecar(doc_id, prev_sidecar);
                        Err(e)
                    }
                }
            }

            EngramRequest::DocCommentResolve {
                command_id,
                doc_id,
                comment_id,
                resolved,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "DocCommentResolve",
                    &(&doc_id, &comment_id, resolved),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let allowed = self.allowed_mounts_for(scope);
                let active_ws = self.resolve_doc_workspace_for_action(
                    scope,
                    doc_id,
                    &[VaultPerm::Read, VaultPerm::Write],
                )?;
                let prev_sidecar = self
                    .doc_store
                    .snapshot_sidecar(doc_id)
                    .map_err(|e| (e.code, e.message))?;
                let comment = self
                    .doc_store
                    .resolve_comment(
                        &self.config,
                        doc_id,
                        comment_id,
                        resolved,
                        &scope.principal_id,
                        &scope.channel_viewers,
                        active_ws,
                        &allowed,
                    )
                    .map_err(|e| (e.code, e.message))?;
                let resp = EngramResponse::DocComment { comment };
                if let Err(e) =
                    self.ledger
                        .record(&self.state_dir, command_id, p_hash, resp.clone())
                {
                    self.doc_store.restore_sidecar(doc_id, prev_sidecar);
                    return Err((e.code, e.message));
                }
                Ok(resp)
            }

            // --- Shared Terminology & Context-Aware Glossaries ---
            EngramRequest::LookupTerm {
                term,
                workspace_id,
                vault_id,
                term_id,
                include_shadowed,
            } => {
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                let store = crate::store::terminology::TerminologyStore::new(
                    self.config.effective_data_dir(),
                );
                match (vault_id, term_id) {
                    (Some(vid), Some(tid)) => {
                        let rec = store
                            .lookup_exact(&self.config, scope, vid, tid, &lookup)
                            .map_err(|e| (e.code, e.message))?;
                        Ok(EngramResponse::TermLookup {
                            effective: Some(rec),
                            shadowed: Vec::new(),
                        })
                    }
                    (Some(_), None) | (None, Some(_)) => Err((
                        ErrorCode::Malformed,
                        "exact terminology lookup requires both vault_id and term_id".to_owned(),
                    )),
                    (None, None) => {
                        let Some(q) = term.as_deref() else {
                            return Err((
                                ErrorCode::Malformed,
                                "lookup_term requires term or (vault_id, term_id)".to_owned(),
                            ));
                        };
                        match store.resolve_effective_term(
                            &self.config,
                            scope,
                            q,
                            workspace_id,
                            include_shadowed,
                            &lookup,
                        ) {
                            Ok(res) => Ok(EngramResponse::TermLookup {
                                effective: Some(res.effective),
                                shadowed: res.shadowed,
                            }),
                            Err(e) if e.code == ErrorCode::NotFound => {
                                Ok(EngramResponse::TermLookup {
                                    effective: None,
                                    shadowed: Vec::new(),
                                })
                            }
                            Err(e) => Err((e.code, e.message)),
                        }
                    }
                }
            }

            EngramRequest::ListTerminology {
                vault_id,
                tier,
                workspace_id,
                query,
                include_candidates,
                cursor,
                limit,
            } => {
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                let store = crate::store::terminology::TerminologyStore::new(
                    self.config.effective_data_dir(),
                );
                let (items, conflicts, next_cursor) = store.list_terminology(
                    &self.config,
                    scope,
                    vault_id,
                    tier,
                    workspace_id,
                    query.as_deref(),
                    include_candidates,
                    cursor.as_deref(),
                    limit,
                    &lookup,
                );
                Ok(EngramResponse::TerminologyList {
                    items,
                    conflicts,
                    next_cursor,
                })
            }

            EngramRequest::UpsertTerm {
                command_id,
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
            } => {
                let p_hash = CommandLedger::hash_params(
                    "UpsertTerm",
                    &(
                        &vault_id,
                        &term_id,
                        base_revision,
                        &term,
                        &aliases,
                        &definition,
                        &markdown_body,
                        &examples,
                        &see_also,
                        case_sensitive,
                        acronym,
                        &classification,
                        &audience,
                    ),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let store = crate::store::terminology::TerminologyStore::new(
                    self.config.effective_data_dir(),
                );
                let existing =
                    term_id.and_then(|tid| store.load_term_by_id(&self.config, vault_id, tid));
                let target_audience = audience
                    .clone()
                    .or_else(|| existing.as_ref().map(|e| e.record.audience.clone()))
                    .unwrap_or(synapse::engram::RecordAudience::VaultDefault);
                let mut text_fields: Vec<&str> = vec![term.as_str(), definition.as_str()];
                if let Some(mb) = markdown_body.as_deref() {
                    text_fields.push(mb);
                }
                if let Some(list) = aliases.as_deref() {
                    for s in list {
                        text_fields.push(s.as_str());
                    }
                }
                if let Some(list) = examples.as_deref() {
                    for s in list {
                        text_fields.push(s.as_str());
                    }
                }
                if let Some(list) = see_also.as_deref() {
                    for s in list {
                        text_fields.push(s.as_str());
                    }
                }
                let payload_sha256 = synapse::engram::terminology_upsert_payload_sha256(
                    vault_id,
                    term_id,
                    base_revision,
                    &term,
                    aliases.as_deref(),
                    &definition,
                    markdown_body.as_deref(),
                    examples.as_deref(),
                    see_also.as_deref(),
                    case_sensitive,
                    acronym,
                    classification,
                    audience.as_ref(),
                );
                let gate = crate::authz::evaluate_terminology_write_gate(
                    &self.config,
                    scope,
                    vault_id,
                    term_id.is_some(),
                    existing.as_ref().map(|e| e.record.status),
                    existing.as_ref().map(|e| e.integrity_tier),
                    &text_fields,
                    &target_audience,
                    &payload_sha256,
                );
                let (status, declassified_by) = match gate {
                    crate::authz::TerminologyWriteDecision::Allow {
                        status,
                        declassified_by,
                    } => (status, declassified_by),
                    crate::authz::TerminologyWriteDecision::QuarantineCandidate => {
                        (synapse::engram::TermStatus::Candidate, None)
                    }
                    crate::authz::TerminologyWriteDecision::Deny { code, reason } => {
                        return Err((code, reason.to_owned()));
                    }
                };
                let prev_file_path = existing.as_ref().and_then(|e| {
                    self.config
                        .vault_by_id(vault_id)
                        .and_then(|(_, vc)| store.term_file_path(vc, &e.location))
                });
                let prev_bytes = prev_file_path.as_ref().and_then(|p| std::fs::read(p).ok());
                let (stored, summary) = store
                    .upsert_term(
                        &self.config,
                        crate::store::terminology::UpsertTermInput {
                            vault_id,
                            term_id,
                            base_revision,
                            term: &term,
                            aliases: aliases.as_deref(),
                            definition: &definition,
                            markdown_body: markdown_body.as_deref(),
                            examples: examples.as_deref(),
                            see_also: see_also.as_deref(),
                            case_sensitive,
                            acronym,
                            classification,
                            audience: audience.as_ref(),
                            status,
                            integrity_tier: scope.taint.integrity_tier,
                            written_by: &scope.principal_id,
                            declassified_by,
                        },
                    )
                    .map_err(|e| (e.code, e.message))?;
                let written_path = self
                    .config
                    .vault_by_id(vault_id)
                    .and_then(|(_, vc)| store.term_file_path(vc, &stored.location));
                let resp = EngramResponse::TermUpserted {
                    record: stored.record,
                    status,
                };
                let ev_ckpt = self.event_log.checkpoint();
                let emitted = match self
                    .append_event(EngramEvent::TerminologyUpdated { vault_id, summary })
                {
                    Ok(ev) => ev,
                    Err(e) => {
                        if let Some(p) = written_path.as_deref() {
                            store.rollback_term_file(p, prev_bytes.as_deref());
                        }
                        return Err((e.code, e.message));
                    }
                };
                if let Err(e) =
                    self.ledger
                        .record(&self.state_dir, command_id, p_hash, resp.clone())
                {
                    let _ = self.event_log.rollback_to(ev_ckpt);
                    if let Some(p) = written_path.as_deref() {
                        store.rollback_term_file(p, prev_bytes.as_deref());
                    }
                    return Err((e.code, e.message));
                }
                self.index_mgr.invalidate(vault_id);
                self.publish_events(&[emitted]);
                Ok(resp)
            }

            EngramRequest::Remember {
                command_id,
                kind,
                mind,
                content,
                source_type,
                source_trust,
                valid_to,
                payload,
                vault_id,
                channel_id,
                subject_ids,
                cues,
                outcome_signals,
                triggers,
                derived_from,
                classification,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "Remember",
                    &(
                        &kind,
                        &mind,
                        &content,
                        &source_type,
                        &source_trust,
                        &valid_to,
                        &payload,
                        &vault_id,
                        &channel_id,
                        &subject_ids,
                        &cues,
                        &outcome_signals,
                        &triggers,
                        &derived_from,
                        &classification,
                    ),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let target_vault =
                    self.default_vault_for_write(vault_id, scope)
                        .ok_or_else(|| {
                            (
                                ErrorCode::Forbidden,
                                "no writable vault available".to_owned(),
                            )
                        })?;
                let payload_sha = sha256_hex(content.as_bytes());
                let audience_ids = if scope.taint.conf_audience.is_empty() {
                    scope.channel_viewers.clone()
                } else {
                    scope.taint.conf_audience.clone()
                };
                let kind_str = format!("{kind:?}").to_ascii_lowercase();
                let (status, declassified_by) = match evaluate_writeback_gate(
                    &self.config,
                    scope,
                    target_vault,
                    &content,
                    &kind_str,
                    &audience_ids,
                    &subject_ids,
                    &payload_sha,
                ) {
                    WritebackDecision::Allow {
                        status,
                        declassified_by,
                    } => (status, declassified_by),
                    WritebackDecision::QuarantineCandidate => (RecordStatus::Candidate, None),
                    WritebackDecision::Deny { code, reason } => {
                        return Err((code, reason.to_owned()));
                    }
                };

                let audience = if audience_ids.is_empty() {
                    RecordAudience::VaultDefault
                } else {
                    RecordAudience::Principals { ids: audience_ids }
                };
                let class = classification.unwrap_or(DataClassification::Internal);
                let active_day_idx = self.mind_store.get_active_clock(&mind).active_day_index;
                let mem = StoredMemory {
                    meta: MemoryFrontMatter {
                        id: MemoryId::from_uuid(Uuid::now_v7()),
                        vault_id: target_vault,
                        kind,
                        mind,
                        source_type,
                        source_trust,
                        written_by: scope.principal_id.clone(),
                        pinned: false,
                        superseded_by: None,
                        supersedes: None,
                        change_note: None,
                        valid_to,
                        use_count: 0,
                        last_used_day: None,
                        recorded_active_day: active_day_idx,
                        last_used_active_day: active_day_idx,
                        successes: 0,
                        failures: 0,
                        salience: 0.5,
                        stability_days: initial_stability(0.5),
                        outcome_salience_set: !outcome_signals.is_empty(),
                        gist: None,
                        recorded_at: now_timestamp(),
                        revision: 1,
                        status: Some(status),
                        audience: Some(audience),
                        classification: class,
                        integrity_tier: scope.taint.integrity_tier,
                        sensitive_tags: scope.taint.sensitive_tags.clone(),
                        channel_id,
                        subject_ids,
                        cues,
                        outcome_signals,
                        triggers,
                        source_refs: Vec::new(),
                        derived_from,
                        declassified_by,
                        payload,
                    },
                    content,
                };
                let prev_mem = self.mind_store.get(target_vault, mem.meta.id).cloned();
                let ev_ckpt = self.event_log.checkpoint();
                let saved = self.mind_store.put(mem).map_err(|e| (e.code, e.message))?;
                let wire = saved.to_wire();
                let emitted = match self.append_event(EngramEvent::MemoryUpdated {
                    memory: wire.clone(),
                }) {
                    Ok(ev) => ev,
                    Err(e) => {
                        let _ =
                            self.mind_store
                                .restore_exact(prev_mem, target_vault, saved.meta.id);
                        self.index_mgr.invalidate(target_vault);
                        return Err((e.code, e.message));
                    }
                };
                let resp = EngramResponse::Memory { memory: wire };
                if let Err(e) =
                    self.ledger
                        .record(&self.state_dir, command_id, p_hash, resp.clone())
                {
                    let _ = self.event_log.rollback_to(ev_ckpt);
                    let _ = self
                        .mind_store
                        .restore_exact(prev_mem, target_vault, saved.meta.id);
                    self.index_mgr.invalidate(target_vault);
                    return Err((e.code, e.message));
                }
                self.index_mgr.invalidate(target_vault);
                self.publish_events(&[emitted]);
                Ok(resp)
            }

            EngramRequest::Recall {
                query,
                mind,
                kinds,
                limit,
            } => {
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();

                let mut by_vault: BTreeMap<VaultId, Vec<&StoredMemory>> = BTreeMap::new();
                for m in &all_snapshot {
                    if m.meta.mind == mind && (kinds.is_empty() || kinds.contains(&m.meta.kind)) {
                        by_vault.entry(m.meta.vault_id).or_default().push(m);
                    }
                }
                let clock = self.mind_store.get_active_clock(&mind);
                let working_self = self.mind_store.get_working_self(&mind);

                let mut hits = Vec::new();
                for (vid, recs) in by_vault {
                    if !scope.has_vault_perms(vid, &[VaultPerm::Read]) {
                        continue;
                    }
                    let vmax = self
                        .config
                        .vault_by_id(vid)
                        .map_or(DataClassification::Internal, |(_, v)| v.max_classification);
                    let mut admitted_ids = BTreeSet::new();
                    let mut admitted_map = BTreeMap::new();
                    for rec in &recs {
                        if admit_record(scope, &rec.auth_meta(), &[VaultPerm::Read], vmax, &lookup)
                        {
                            admitted_ids.insert(rec.meta.id);
                            admitted_map.insert(rec.meta.id, *rec);
                        }
                    }
                    if admitted_ids.is_empty() {
                        continue;
                    }
                    // Always index the COMPLETE vault so kind-filtered queries never persist a partial .idx.
                    let full_vault_recs: Vec<&StoredMemory> = all_snapshot
                        .iter()
                        .filter(|m| m.meta.vault_id == vid)
                        .collect();
                    let idx = self.index_mgr.ensure_vault_index_split(
                        &self.data_dir,
                        &self.cache_dir,
                        vid,
                        &full_vault_recs,
                    );
                    let scored = idx.score_admitted(&query, &admitted_ids);
                    for (id, (rel, cues)) in scored {
                        if let Some(rec) = admitted_map.get(&id) {
                            let ref_day = rec
                                .meta
                                .last_used_active_day
                                .max(rec.meta.recorded_active_day);
                            #[allow(clippy::cast_precision_loss)]
                            let elapsed_days =
                                clock.active_day_index.saturating_sub(ref_day) as f64;
                            let goal_bias = compute_goal_bias(
                                &working_self.goals,
                                &rec.content,
                                &rec.meta.cues,
                            );
                            let r = retrievability(elapsed_days, rec.meta.stability_days);
                            let rank = rank_score(rel, r, rec.meta.salience, goal_bias);
                            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                            let score_micro = (rank * 500_000.0).clamp(0.0, 1_000_000.0) as u32;
                            hits.push(MemoryRecallHit {
                                memory: rec.to_wire(),
                                score_micro,
                                matched_cues: cues,
                            });
                        }
                    }
                }
                hits.sort_by(|a, b| {
                    b.score_micro
                        .cmp(&a.score_micro)
                        .then_with(|| a.memory.id.cmp(&b.memory.id))
                });
                hits.truncate(limit as usize);
                Ok(EngramResponse::RecallHits { hits })
            }

            EngramRequest::GetMemory { id } => {
                let Some(mem) = self.mind_store.find_by_id(id).cloned() else {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                };
                let vmax = self
                    .config
                    .vault_by_id(mem.meta.vault_id)
                    .map_or(DataClassification::Internal, |(_, v)| v.max_classification);
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                if !admit_record(scope, &mem.auth_meta(), &[VaultPerm::Read], vmax, &lookup) {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                }
                Ok(EngramResponse::Memory {
                    memory: mem.to_wire(),
                })
            }

            EngramRequest::ListMemories { mind, kinds, limit } => {
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                let mut memories = Vec::new();
                for m in &all_snapshot {
                    if m.meta.mind != mind {
                        continue;
                    }
                    if !kinds.is_empty() && !kinds.contains(&m.meta.kind) {
                        continue;
                    }
                    let vmax = self
                        .config
                        .vault_by_id(m.meta.vault_id)
                        .map_or(DataClassification::Internal, |(_, v)| v.max_classification);
                    if admit_record(scope, &m.auth_meta(), &[VaultPerm::Read], vmax, &lookup) {
                        memories.push(m.to_wire());
                    }
                }
                memories.truncate(limit as usize);
                Ok(EngramResponse::Memories { memories })
            }

            EngramRequest::PatchMemory {
                command_id,
                id,
                base_revision,
                content,
            } => {
                let p_hash =
                    CommandLedger::hash_params("PatchMemory", &(&id, base_revision, &content));
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let Some(mut mem) = self.mind_store.find_by_id(id).cloned() else {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                };
                if !scope.has_vault_perms(mem.meta.vault_id, &[VaultPerm::Write]) {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                }
                if mem.meta.revision != base_revision {
                    return Err((
                        ErrorCode::RevisionConflict,
                        "memory revision conflict".to_owned(),
                    ));
                }
                let prev_mem = mem.clone();
                let ev_ckpt = self.event_log.checkpoint();
                mem.content = content;
                mem.meta.revision = mem.meta.revision.saturating_add(1);
                let saved = self.mind_store.put(mem).map_err(|e| (e.code, e.message))?;
                let wire = saved.to_wire();
                let emitted = match self.append_event(EngramEvent::MemoryUpdated {
                    memory: wire.clone(),
                }) {
                    Ok(ev) => ev,
                    Err(e) => {
                        let _ = self.mind_store.restore_exact(
                            Some(prev_mem),
                            saved.meta.vault_id,
                            saved.meta.id,
                        );
                        self.index_mgr.invalidate(saved.meta.vault_id);
                        return Err((e.code, e.message));
                    }
                };
                let resp = EngramResponse::Memory { memory: wire };
                if let Err(e) =
                    self.ledger
                        .record(&self.state_dir, command_id, p_hash, resp.clone())
                {
                    let _ = self.event_log.rollback_to(ev_ckpt);
                    let _ = self.mind_store.restore_exact(
                        Some(prev_mem),
                        saved.meta.vault_id,
                        saved.meta.id,
                    );
                    self.index_mgr.invalidate(saved.meta.vault_id);
                    return Err((e.code, e.message));
                }
                self.index_mgr.invalidate(saved.meta.vault_id);
                self.publish_events(&[emitted]);
                Ok(resp)
            }

            EngramRequest::SupersedeMemory {
                command_id,
                old_id,
                new_content,
                reason,
            } => {
                let p_hash = CommandLedger::hash_params(
                    "SupersedeMemory",
                    &(&old_id, &new_content, &reason),
                );
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let Some(mut old_mem) = self.mind_store.find_by_id(old_id).cloned() else {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                };
                if !scope.has_vault_perms(old_mem.meta.vault_id, &[VaultPerm::Write]) {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                }
                let prev_old = old_mem.clone();
                let new_id = MemoryId::from_uuid(Uuid::now_v7());
                let change_note =
                    format_supersession_change(&old_mem.content, &new_content, reason.as_deref());
                old_mem.meta.superseded_by = Some(new_id);
                old_mem.meta.status = Some(RecordStatus::Superseded);
                old_mem.meta.revision = old_mem.meta.revision.saturating_add(1);
                let new_mem = StoredMemory {
                    meta: MemoryFrontMatter {
                        id: new_id,
                        supersedes: Some(old_id),
                        superseded_by: None,
                        change_note: Some(change_note),
                        status: Some(RecordStatus::Active),
                        recorded_at: now_timestamp(),
                        revision: 1,
                        ..old_mem.meta.clone()
                    },
                    content: new_content,
                };
                let saved_old = self
                    .mind_store
                    .put(old_mem)
                    .map_err(|e| (e.code, e.message))?;
                let saved = match self.mind_store.put(new_mem) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = self.mind_store.restore_exact(
                            Some(prev_old),
                            saved_old.meta.vault_id,
                            old_id,
                        );
                        return Err((e.code, e.message));
                    }
                };
                let wire = saved.to_wire();
                let resp = EngramResponse::Memory {
                    memory: wire.clone(),
                };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![
                        EngramEvent::MemoryForgotten {
                            id: old_id,
                            mind: saved_old.meta.mind,
                        },
                        EngramEvent::MemoryUpdated { memory: wire },
                    ],
                ) {
                    Ok(r) => {
                        self.index_mgr.invalidate(saved.meta.vault_id);
                        Ok(r)
                    }
                    Err(e) => {
                        let _ =
                            self.mind_store
                                .restore_exact(None, saved.meta.vault_id, saved.meta.id);
                        let _ = self.mind_store.restore_exact(
                            Some(prev_old),
                            saved_old.meta.vault_id,
                            old_id,
                        );
                        self.index_mgr.invalidate(saved.meta.vault_id);
                        Err(e)
                    }
                }
            }

            EngramRequest::SetMemoryPinned {
                command_id,
                id,
                pinned,
            } => {
                let p_hash = CommandLedger::hash_params("SetMemoryPinned", &(&id, pinned));
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let Some(mut mem) = self.mind_store.find_by_id(id).cloned() else {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                };
                if !scope.has_vault_perms(mem.meta.vault_id, &[VaultPerm::Write]) {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                }
                let prev_mem = mem.clone();
                mem.meta.pinned = pinned;
                mem.meta.revision = mem.meta.revision.saturating_add(1);
                let saved = self.mind_store.put(mem).map_err(|e| (e.code, e.message))?;
                let wire = saved.to_wire();
                let resp = EngramResponse::Memory {
                    memory: wire.clone(),
                };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::MemoryUpdated { memory: wire }],
                ) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        let _ = self.mind_store.restore_exact(
                            Some(prev_mem),
                            saved.meta.vault_id,
                            saved.meta.id,
                        );
                        Err(e)
                    }
                }
            }

            EngramRequest::ForgetMemory { command_id, id } => {
                let p_hash = CommandLedger::hash_params("ForgetMemory", &id);
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let Some(mem) = self.mind_store.find_by_id(id).cloned() else {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                };
                if !scope.has_vault_perms(mem.meta.vault_id, &[VaultPerm::Write]) {
                    return Err((ErrorCode::NotFound, "memory not found".to_owned()));
                }
                let prev_mem = mem.clone();
                self.mind_store
                    .forget(mem.meta.vault_id, id)
                    .map_err(|e| (e.code, e.message))?;
                let resp = EngramResponse::Forgotten { id };
                match self.commit_events_and_ledger(
                    command_id,
                    p_hash,
                    resp,
                    vec![EngramEvent::MemoryForgotten {
                        id,
                        mind: mem.meta.mind,
                    }],
                ) {
                    Ok(r) => {
                        self.index_mgr.invalidate(mem.meta.vault_id);
                        Ok(r)
                    }
                    Err(e) => {
                        self.mind_store.restore_forgotten(prev_mem);
                        self.index_mgr.invalidate(mem.meta.vault_id);
                        Err(e)
                    }
                }
            }

            EngramRequest::RecordSpacedUse { command_id, ids } => {
                let p_hash = CommandLedger::hash_params("RecordSpacedUse", &ids);
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let mut count = 0u32;
                let mut prevs = Vec::new();
                let mut events = Vec::new();
                for id in ids {
                    let Some(mut mem) = self.mind_store.find_by_id(id).cloned() else {
                        continue;
                    };
                    if !scope.has_vault_perms(mem.meta.vault_id, &[VaultPerm::Write]) {
                        continue;
                    }
                    let prev_mem = mem.clone();
                    mem.meta.use_count = mem.meta.use_count.saturating_add(1);
                    mem.meta.last_used_active_day = self
                        .mind_store
                        .get_active_clock(&mem.meta.mind)
                        .active_day_index;
                    mem.meta.stability_days *= 1.5;
                    if mem.meta.kind == MemoryKind::Skill
                        && should_demote_skill(mem.meta.successes, mem.meta.failures)
                    {
                        mem.meta.status = Some(RecordStatus::Candidate);
                    }
                    mem.meta.revision = mem.meta.revision.saturating_add(1);
                    if let Ok(saved) = self.mind_store.put(mem) {
                        prevs.push((saved.meta.vault_id, saved.meta.id, Some(prev_mem)));
                        events.push(EngramEvent::MemoryUpdated {
                            memory: saved.to_wire(),
                        });
                        count = count.saturating_add(1);
                    }
                }
                let resp = EngramResponse::SpacedUseRecorded { count };
                match self.commit_events_and_ledger(command_id, p_hash, resp, events) {
                    Ok(r) => Ok(r),
                    Err(e) => {
                        self.mind_store.restore_batch(prevs);
                        Err(e)
                    }
                }
            }

            EngramRequest::Prime(prime_req) => {
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                let refs: Vec<&StoredMemory> = all_snapshot.iter().collect();
                let answer = run_prime(
                    &self.config,
                    &self.state_dir,
                    scope,
                    &prime_req,
                    &refs,
                    &lookup,
                    &mut self.index_mgr,
                )?;
                Ok(EngramResponse::Prime(answer))
            }

            EngramRequest::ExportMarkdown { mind } => {
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                let recs: Vec<&StoredMemory> = all_snapshot
                    .iter()
                    .filter(|m| {
                        let vmax = self
                            .config
                            .vault_by_id(m.meta.vault_id)
                            .map_or(DataClassification::Internal, |(_, v)| v.max_classification);
                        m.meta.mind == mind
                            && admit_record(
                                scope,
                                &m.auth_meta(),
                                &[VaultPerm::Read],
                                vmax,
                                &lookup,
                            )
                    })
                    .collect();
                let (bundle, record_count) = self
                    .mind_store
                    .export_bundle(&recs)
                    .map_err(|e| (e.code, e.message))?;
                Ok(EngramResponse::MarkdownBundle {
                    bundle,
                    record_count,
                })
            }

            EngramRequest::ImportMarkdown {
                command_id,
                mind,
                toml_markdown_bundle,
            } => {
                let p_hash =
                    CommandLedger::hash_params("ImportMarkdown", &(&mind, &toml_markdown_bundle));
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let vid = self.default_vault_for_write(None, scope).ok_or_else(|| {
                    (
                        ErrorCode::Forbidden,
                        "no writable vault available".to_owned(),
                    )
                })?;
                let writable_vaults: BTreeSet<VaultId> = self
                    .config
                    .vaults
                    .values()
                    .filter(|v| {
                        matches!(v.kind, VaultKind::AgentMind | VaultKind::SharedMind)
                            && !v.read_only
                            && scope.has_vault_perms(v.id, &[VaultPerm::Write])
                    })
                    .map(|v| v.id)
                    .collect();
                let audience = if scope.channel_viewers.is_empty() {
                    RecordAudience::VaultDefault
                } else {
                    RecordAudience::Principals {
                        ids: scope.channel_viewers.clone(),
                    }
                };
                let ev_ckpt = self.event_log.checkpoint();
                let (imported, prev_states) = self
                    .mind_store
                    .import_bundle(
                        vid,
                        &writable_vaults,
                        &mind,
                        &toml_markdown_bundle,
                        &scope.principal_id,
                        audience,
                        DataClassification::Internal,
                    )
                    .map_err(|e| (e.code, e.message))?;
                let mut touched_vaults = BTreeSet::new();
                for m in &imported {
                    touched_vaults.insert(m.meta.vault_id);
                }
                let mut memories = Vec::with_capacity(imported.len());
                let mut emitted = Vec::with_capacity(imported.len());
                for m in imported {
                    let wire = m.to_wire();
                    match self.append_event(EngramEvent::MemoryUpdated {
                        memory: wire.clone(),
                    }) {
                        Ok(ev) => emitted.push(ev),
                        Err(e) => {
                            let _ = self.event_log.rollback_to(ev_ckpt);
                            self.mind_store.restore_batch(prev_states);
                            for touched in &touched_vaults {
                                self.index_mgr.invalidate(*touched);
                            }
                            return Err((e.code, e.message));
                        }
                    }
                    memories.push(wire);
                }
                let resp = EngramResponse::Memories { memories };
                if let Err(e) =
                    self.ledger
                        .record(&self.state_dir, command_id, p_hash, resp.clone())
                {
                    let _ = self.event_log.rollback_to(ev_ckpt);
                    self.mind_store.restore_batch(prev_states);
                    for touched in &touched_vaults {
                        self.index_mgr.invalidate(*touched);
                    }
                    return Err((e.code, e.message));
                }
                for touched in touched_vaults {
                    self.index_mgr.invalidate(touched);
                }
                self.publish_events(&emitted);
                Ok(resp)
            }

            EngramRequest::ListTriggers { mind } => Ok(EngramResponse::Triggers {
                triggers: self.mind_store.list_triggers(&mind),
            }),

            EngramRequest::RunDream { command_id, mind } => {
                let p_hash = CommandLedger::hash_params("RunDream", &mind);
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let scoped: Vec<StoredMemory> = self
                    .mind_store
                    .all_memories()
                    .filter(|m| m.meta.mind == mind)
                    .cloned()
                    .collect();
                let ev_ckpt = self.event_log.checkpoint();
                let (_count, emitted, written) = self
                    .apply_dream_staged(&scoped)
                    .map_err(|e| (e.code, e.message))?;
                let resp = EngramResponse::DreamScheduled {
                    mind,
                    completed_at: now_timestamp(),
                };
                if let Err(e) =
                    self.ledger
                        .record(&self.state_dir, command_id, p_hash, resp.clone())
                {
                    let _ = self.event_log.rollback_to(ev_ckpt);
                    for (rvid, _, _) in &written {
                        self.index_mgr.invalidate(*rvid);
                    }
                    self.mind_store.restore_batch(written);
                    return Err((e.code, e.message));
                }
                self.publish_events(&emitted);
                Ok(resp)
            }

            EngramRequest::GetWorkingSelf { mind } => Ok(EngramResponse::WorkingSelf {
                working_self: self.mind_store.get_working_self(&mind).to_wire(),
            }),

            EngramRequest::SetWorkingSelf {
                command_id,
                mind,
                goals,
            } => {
                let p_hash = CommandLedger::hash_params("SetWorkingSelf", &(&mind, &goals));
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let prev_ws = self
                    .mind_store
                    .snapshot_working_self(&mind)
                    .map_err(|e| (e.code, e.message))?;
                let state = self
                    .mind_store
                    .set_working_self(&mind, goals)
                    .map_err(|e| (e.code, e.message))?;
                let resp = EngramResponse::WorkingSelf {
                    working_self: state.to_wire(),
                };
                if let Err(e) =
                    self.ledger
                        .record(&self.state_dir, command_id, p_hash, resp.clone())
                {
                    self.mind_store.restore_working_self(&mind, prev_ws);
                    return Err((e.code, e.message));
                }
                Ok(resp)
            }

            EngramRequest::GetActiveClock { mind } => {
                let clock = self.mind_store.get_active_clock(&mind);
                Ok(EngramResponse::ActiveClock {
                    mind,
                    active_day: clock.active_day,
                })
            }

            EngramRequest::AdvanceActiveClock {
                command_id,
                mind,
                calendar_day,
            } => {
                let p_hash =
                    CommandLedger::hash_params("AdvanceActiveClock", &(&mind, &calendar_day));
                if let Some(cached) = self
                    .ledger
                    .lookup(command_id, &p_hash)
                    .map_err(|e| (e.code, e.message))?
                {
                    return Ok(cached);
                }
                let prev_clock = self
                    .mind_store
                    .snapshot_clock(&mind)
                    .map_err(|e| (e.code, e.message))?;
                let clock = self
                    .mind_store
                    .advance_active_clock(&mind, &calendar_day)
                    .map_err(|e| (e.code, e.message))?;
                let resp = EngramResponse::ActiveClock {
                    mind: mind.clone(),
                    active_day: clock.active_day,
                };
                if let Err(e) =
                    self.ledger
                        .record(&self.state_dir, command_id, p_hash, resp.clone())
                {
                    self.mind_store.restore_clock(&mind, prev_clock);
                    return Err((e.code, e.message));
                }
                Ok(resp)
            }
        }
    }

    fn build_snapshot(
        &self,
        scope: &EffectiveScope,
        target: &EngramSubscriptionTarget,
    ) -> EngramSnapshot {
        match target {
            EngramSubscriptionTarget::Docs { scope: qscope } => {
                let allowed = self.allowed_mounts_for(scope);
                let mounts = self.doc_store.list_mounts(&self.config, Some(&allowed));
                let ws_opt = match qscope {
                    DocScopeQuery::Workspace { workspace_id, .. } => Some(*workspace_id),
                    DocScopeQuery::AllAccessible { workspace_id } => *workspace_id,
                    DocScopeQuery::Mounted { .. } => None,
                };
                let folders = ws_opt.map_or_else(Vec::new, |ws| {
                    self.doc_store.list_folders(ws, scope.workspace_id)
                });
                let docs = self.doc_store.list_docs(
                    &self.config,
                    qscope,
                    &scope.principal_id,
                    &scope.channel_viewers,
                    scope.workspace_id,
                    &allowed,
                );
                EngramSnapshot::Docs {
                    mounts,
                    folders,
                    docs,
                }
            }
            EngramSubscriptionTarget::Memories { mind } => {
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                let memories = all_snapshot
                    .iter()
                    .filter(|m| {
                        let vmax = self
                            .config
                            .vault_by_id(m.meta.vault_id)
                            .map_or(DataClassification::Internal, |(_, v)| v.max_classification);
                        &m.meta.mind == mind
                            && admit_record(
                                scope,
                                &m.auth_meta(),
                                &[VaultPerm::Read],
                                vmax,
                                &lookup,
                            )
                    })
                    .map(StoredMemory::to_wire)
                    .collect();
                EngramSnapshot::Memories {
                    mind: mind.clone(),
                    memories,
                }
            }
            EngramSubscriptionTarget::Terminology {
                vault_id,
                workspace_id,
            } => {
                let all_snapshot: Vec<StoredMemory> =
                    self.mind_store.all_memories().cloned().collect();
                let lookup_map: BTreeMap<(VaultId, MemoryId), crate::authz::RecordAuthMeta> =
                    all_snapshot
                        .iter()
                        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
                        .collect();
                let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();
                let store = crate::store::terminology::TerminologyStore::new(
                    self.config.effective_data_dir(),
                );
                let (items, conflicts, _) = store.list_terminology(
                    &self.config,
                    scope,
                    *vault_id,
                    None,
                    *workspace_id,
                    None,
                    scope.is_direct_person,
                    None,
                    200,
                    &lookup,
                );
                EngramSnapshot::Terminology { items, conflicts }
            }
        }
    }
}

/// Starts `engramd` with split XDG `(state_dir, data_dir, cache_dir)` directories.
pub async fn serve_split(
    config: EngramConfig,
    state_dir: PathBuf,
    data_dir: PathBuf,
    cache_dir: PathBuf,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), StoreError> {
    let core = Arc::new(Mutex::new(EngramCore::open_split(
        config.clone(),
        state_dir,
        data_dir,
        cache_dir,
    )?));
    let mut handles = Vec::new();

    if let Some(unix_path) = config.server.listen_unix.clone() {
        if let Some(parent) = unix_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| StoreError::new(ErrorCode::Internal, e.to_string()))?;
        }
        if unix_path.exists() {
            let _ = fs::remove_file(&unix_path);
        }
        let listener = UnixListener::bind(&unix_path)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("bind unix: {e}")))?;
        fs::set_permissions(&unix_path, Permissions::from_mode(0o600))
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("chmod 0600 unix: {e}")))?;

        let core_unix = Arc::clone(&core);
        let mut rx = shutdown.clone();
        handles.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    accept_res = listener.accept() => {
                        let Ok((stream, _)) = accept_res else { break; };
                        // Pre-read Unix peer UID verification (zero unsafe).
                        let euid = rustix::process::geteuid().as_raw();
                        let Ok(cred) = stream.peer_cred() else { continue; };
                        if cred.uid() != euid {
                            continue;
                        }
                        let c = Arc::clone(&core_unix);
                        tokio::spawn(async move {
                            let _ = handle_connection(c, stream, true).await;
                        });
                    }
                }
            }
            let _ = fs::remove_file(&unix_path);
        }));
    }

    if !config.server.listen_tcp.is_empty() {
        let acceptor = build_tls_acceptor(&config)?;
        for addr in &config.server.listen_tcp {
            let listener = TcpListener::bind(addr).await.map_err(|e| {
                StoreError::new(ErrorCode::Internal, format!("bind tcp {addr}: {e}"))
            })?;
            let core_tcp = Arc::clone(&core);
            let acc = acceptor.clone();
            let mut rx = shutdown.clone();
            handles.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        accept_res = listener.accept() => {
                            let Ok((tcp, _)) = accept_res else { break; };
                            let a = acc.clone();
                            let c = Arc::clone(&core_tcp);
                            tokio::spawn(async move {
                                if let Ok(tls) = a.accept(tcp).await {
                                    let _ = handle_connection(c, tls, false).await;
                                }
                            });
                        }
                    }
                }
            }));
        }
    }

    let _ = shutdown.changed().await;
    for h in handles {
        let _ = h.await;
    }
    Ok(())
}

/// Starts `engramd` on the configured Unix socket (and optional TLS 1.3 TCP listeners)
/// until `shutdown` transitions to `true`.
pub async fn serve(
    config: EngramConfig,
    state_dir: PathBuf,
    shutdown: watch::Receiver<bool>,
) -> Result<(), StoreError> {
    let data_dir = state_dir.clone();
    let cache_dir = state_dir.join("cache");
    serve_split(config, state_dir, data_dir, cache_dir, shutdown).await
}

/// Runs a single framed Synapse connection over stdin/stdout with split XDG directories.
pub async fn serve_stdio_split(
    config: EngramConfig,
    state_dir: PathBuf,
    data_dir: PathBuf,
    cache_dir: PathBuf,
) -> Result<(), StoreError> {
    let core = Arc::new(Mutex::new(EngramCore::open_split(
        config, state_dir, data_dir, cache_dir,
    )?));
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    let stream = StdioStream { stdin, stdout };
    handle_connection(core, stream, true)
        .await
        .map_err(|e| StoreError::new(ErrorCode::Internal, e))
}

/// Runs a single framed Synapse connection over stdin/stdout (`engram stdio`).
pub async fn serve_stdio(config: EngramConfig, state_dir: PathBuf) -> Result<(), StoreError> {
    let data_dir = state_dir.clone();
    let cache_dir = state_dir.join("cache");
    serve_stdio_split(config, state_dir, data_dir, cache_dir).await
}

struct StdioStream {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
}

impl AsyncRead for StdioStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_read(cx, buf)
    }
}

impl AsyncWrite for StdioStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stdout).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_shutdown(cx)
    }
}

fn build_tls_acceptor(config: &EngramConfig) -> Result<TlsAcceptor, StoreError> {
    let cert_path = config
        .server
        .tls_cert
        .as_deref()
        .ok_or_else(|| StoreError::new(ErrorCode::Internal, "missing tls_cert"))?;
    let key_path = config
        .server
        .tls_key
        .as_deref()
        .ok_or_else(|| StoreError::new(ErrorCode::Internal, "missing tls_key"))?;

    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| StoreError::new(ErrorCode::Internal, format!("tls versions: {e}")))?;
    let server_cfg = if let Some(ca_path) = &config.server.tls_client_ca {
        let ca_certs = load_certs(ca_path)?;
        let mut roots = RootCertStore::empty();
        for c in ca_certs {
            roots
                .add(c)
                .map_err(|e| StoreError::new(ErrorCode::Internal, format!("add CA cert: {e}")))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("client verifier: {e}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("tls config: {e}")))?
    } else if config.server.require_client_mtls_on_tcp {
        return Err(StoreError::new(
            ErrorCode::Internal,
            "require_client_mtls_on_tcp = true requires tls_client_ca",
        ));
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("tls config: {e}")))?
    };

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, StoreError> {
    let bytes = fs::read(path).map_err(|e| {
        StoreError::new(
            ErrorCode::Internal,
            format!("read cert {}: {e}", path.display()),
        )
    })?;
    if path.extension().and_then(|s| s.to_str()) == Some("der") {
        return Ok(vec![CertificateDer::from(bytes)]);
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<_, _>>()
        .map_err(|e| StoreError::new(ErrorCode::Internal, format!("parse cert PEM: {e}")))?;
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, StoreError> {
    let bytes = fs::read(path).map_err(|e| {
        StoreError::new(
            ErrorCode::Internal,
            format!("read key {}: {e}", path.display()),
        )
    })?;
    if path.extension().and_then(|s| s.to_str()) == Some("pk8") {
        return PrivateKeyDer::try_from(bytes)
            .map_err(|e| StoreError::new(ErrorCode::Internal, format!("parse pk8 key: {e}")));
    }
    PrivateKeyDer::from_pem_slice(&bytes)
        .map_err(|e| StoreError::new(ErrorCode::Internal, format!("parse key PEM: {e}")))
}

async fn write_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &EngramServerFrame,
) -> Result<(), String> {
    let bytes = encode_frame(frame, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
    writer.write_all(&bytes).await.map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())
}

#[allow(clippy::too_many_lines)]
async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    core: Arc<Mutex<EngramCore>>,
    stream: S,
    is_local_unix_owner: bool,
) -> Result<(), String> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut decoder = FrameDecoder::new(MAX_HELLO_BYTES);
    let mut scratch = vec![0u8; 8_192];

    // Phase 1: Handshake (MAX_HELLO_BYTES limit).
    let hello: ClientHello = loop {
        match decoder.try_next::<EngramClientFrame>() {
            Ok(Some(EngramClientFrame::Hello(h))) => break h,
            Ok(Some(_)) => {
                let _ = write_frame_async(
                    &mut writer,
                    &EngramServerFrame::Error(ErrorFrame::connection(
                        ErrorCode::HelloRequired,
                        "Hello frame must be sent first",
                    )),
                )
                .await;
                return Ok(());
            }
            Ok(None) => {
                let n = reader.read(&mut scratch).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Ok(());
                }
                if let Err(e) = decoder.push_one(&scratch[..n]) {
                    let _ = write_frame_async(
                        &mut writer,
                        &EngramServerFrame::Error(ErrorFrame::connection(
                            ErrorCode::FrameTooLarge,
                            e.to_string(),
                        )),
                    )
                    .await;
                    return Ok(());
                }
            }
            Err(e) => {
                let _ = write_frame_async(
                    &mut writer,
                    &EngramServerFrame::Error(ErrorFrame::connection(
                        ErrorCode::Malformed,
                        e.to_string(),
                    )),
                )
                .await;
                return Ok(());
            }
        }
    };

    if let Err(err) = validate_handshake(&hello, ServiceKind::Engramd) {
        let _ = write_frame_async(
            &mut writer,
            &EngramServerFrame::Error(ErrorFrame::connection(err.code, err.message)),
        )
        .await;
        return Ok(());
    }

    let (base_scope, role, server_hello, mut sub_rx) = {
        let guard = core.lock().await;
        let now_secs = now_unix_secs();
        let (scope, role) = match &hello.auth {
            Some(ClientAuth::Bearer { token } | ClientAuth::ScopedBearer { token, .. }) => {
                let Some((_, grant)) = guard.config.verify_bearer_token(token) else {
                    drop(guard);
                    let _ = write_frame_async(
                        &mut writer,
                        &EngramServerFrame::Error(ErrorFrame::connection(
                            ErrorCode::Unauthenticated,
                            "invalid bearer token",
                        )),
                    )
                    .await;
                    return Ok(());
                };
                match EffectiveScope::from_token_grant(&guard.config, grant, now_secs) {
                    Ok(s) => (s, ConnectionRole::Agent),
                    Err(e) => {
                        drop(guard);
                        let _ = write_frame_async(
                            &mut writer,
                            &EngramServerFrame::Error(ErrorFrame::connection(e.code, e.message)),
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
            Some(ClientAuth::Pair { .. }) => {
                drop(guard);
                let _ = write_frame_async(
                    &mut writer,
                    &EngramServerFrame::Error(ErrorFrame::connection(
                        ErrorCode::Unauthenticated,
                        "pairing not supported on engramd",
                    )),
                )
                .await;
                return Ok(());
            }
            None if is_local_unix_owner => {
                if let Some(owner) = &guard.owner {
                    (
                        EffectiveScope::local_personal_owner(&guard.config, owner),
                        ConnectionRole::Operator,
                    )
                } else {
                    // Non-personal mode on Unix socket: allow ScopedRequest / signed ops only.
                    (
                        EffectiveScope {
                            principal_id: "unix-issuer".to_owned(),
                            is_direct_person: false,
                            is_local_owner: false,
                            channel_viewers: BTreeSet::new(),
                            workspace_id: None,
                            vault_perms: BTreeMap::new(),
                            max_classification: DataClassification::Public,
                            taint: synapse::engram::TaintLabel::default(),
                            approval: None,
                            issuer_host_id: None,
                        },
                        ConnectionRole::Agent,
                    )
                }
            }
            None => {
                drop(guard);
                let _ = write_frame_async(
                    &mut writer,
                    &EngramServerFrame::Error(ErrorFrame::connection(
                        ErrorCode::Unauthenticated,
                        "authentication credential required",
                    )),
                )
                .await;
                return Ok(());
            }
        };

        let offered = EngramCore::offered_capabilities();
        let caps = negotiate_capabilities(&hello.requested_capabilities, &offered);
        let sh = ServerHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Engramd,
            server: ServerIdentity {
                host_id: HostId::from_uuid(guard.config.server.id),
                server_name: guard.config.server.name.clone(),
                instance_id: guard.instance_id.clone(),
            },
            log_id: guard.event_log.log_id(),
            high_water: guard.event_log.high_water(),
            role: role.clone(),
            visibility: VisibilityGrantSummary {
                principal_id: scope.principal_id.clone(),
                mounted_docs: !guard.allowed_mounts_for(&scope).is_empty(),
                allowed_minds: BTreeSet::new(),
            },
            capabilities: caps,
            limits: FrameLimits {
                max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).unwrap_or(u32::MAX),
                heartbeat_ms: DEFAULT_HEARTBEAT_MS,
            },
            paired: None,
        };
        let rx = guard.events_tx.subscribe();
        (scope, role, sh, rx)
    };
    let _ = role;

    let negotiated_caps = server_hello.capabilities.clone();
    write_frame_async(&mut writer, &EngramServerFrame::Hello(server_hello)).await?;
    decoder.set_max_len(MAX_FRAME_BYTES);

    // Phase 2: Authenticated RPC & subscription loop.
    let mut active_subs: BTreeMap<SubscriptionId, ActiveSub> = BTreeMap::new();
    let mut next_sub_id: u64 = 1;

    loop {
        tokio::select! {
            item = sub_rx.recv() => {
                match item {
                    Ok(BroadcastItem::VisibilityRevoked) => {
                        let ids: Vec<SubscriptionId> = active_subs.keys().copied().collect();
                        for sub_id in ids {
                            let _ = write_frame_async(
                                &mut writer,
                                &EngramServerFrame::Resync(ResyncFrame {
                                    subscription_id: sub_id,
                                    reason: ResyncReason::VisibilityRevoked,
                                    high_water: None,
                                }),
                            ).await;
                        }
                        active_subs.clear();
                    }
                    Ok(BroadcastItem::Event(ev)) => {
                        let matched: Vec<(SubscriptionId, Option<Sequence>)> = {
                            let guard = core.lock().await;
                            active_subs
                                .iter_mut()
                                .filter_map(|(sub_id, sub)| {
                                    if guard.event_matches_subscription(&sub.scope, &sub.target, &ev.event) {
                                        let prev = sub.last_delivered;
                                        sub.last_delivered = Some(ev.sequence);
                                        Some((*sub_id, prev))
                                    } else {
                                        None
                                    }
                                })
                                .collect()
                        };
                        for (sub_id, previous) in matched {
                            let env = EventEnvelope {
                                subscription_id: sub_id,
                                sequence: ev.sequence,
                                previous,
                                body: ev.event.clone(),
                            };
                            let _ = write_frame_async(&mut writer, &EngramServerFrame::Event(env)).await;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        for sub_id in active_subs.keys().copied() {
                            let _ = write_frame_async(
                                &mut writer,
                                &EngramServerFrame::Resync(ResyncFrame {
                                    subscription_id: sub_id,
                                    reason: ResyncReason::Behind,
                                    high_water: None,
                                }),
                            ).await;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            read_res = reader.read(&mut scratch) => {
                let n = read_res.map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                if let Err(e) = decoder.push(&scratch[..n]) {
                    let _ = write_frame_async(
                        &mut writer,
                        &EngramServerFrame::Error(ErrorFrame::connection(
                            ErrorCode::FrameTooLarge,
                            e.to_string(),
                        )),
                    ).await;
                    break;
                }
                loop {
                    match decoder.try_next::<EngramClientFrame>() {
                        Ok(None) => break,
                        Err(e) => {
                            let _ = write_frame_async(
                                &mut writer,
                                &EngramServerFrame::Error(ErrorFrame::request(
                                    RequestId(0),
                                    ErrorCode::Malformed,
                                    e.to_string(),
                                    false,
                                )),
                            ).await;
                        }
                        Ok(Some(frame)) => {
                            handle_client_frame(
                                &core,
                                &base_scope,
                                &negotiated_caps,
                                frame,
                                &mut writer,
                                &mut active_subs,
                                &mut next_sub_id,
                            ).await?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

struct ActiveSub {
    scope: EffectiveScope,
    target: EngramSubscriptionTarget,
    last_delivered: Option<Sequence>,
}

fn is_terminology_request(req: &EngramRequest) -> bool {
    matches!(
        req,
        EngramRequest::LookupTerm { .. }
            | EngramRequest::ListTerminology { .. }
            | EngramRequest::UpsertTerm { .. }
    )
}

#[allow(clippy::too_many_lines, clippy::similar_names)]
async fn handle_client_frame<W: AsyncWrite + Unpin>(
    core: &Arc<Mutex<EngramCore>>,
    base_scope: &EffectiveScope,
    negotiated_caps: &BTreeSet<Capability>,
    frame: EngramClientFrame,
    writer: &mut W,
    active_subs: &mut BTreeMap<SubscriptionId, ActiveSub>,
    next_sub_id: &mut u64,
) -> Result<(), String> {
    match frame {
        EngramClientFrame::Hello(_) => {
            write_frame_async(
                writer,
                &EngramServerFrame::Error(ErrorFrame::connection(
                    ErrorCode::Malformed,
                    "duplicate Hello frame",
                )),
            )
            .await
        }
        EngramClientFrame::Ping(ping) => {
            write_frame_async(
                writer,
                &EngramServerFrame::Pong(PongFrame { nonce: ping.nonce }),
            )
            .await
        }
        EngramClientFrame::Pong(_) => Ok(()),
        EngramClientFrame::Request(req) => {
            let result = if is_terminology_request(&req.body) {
                if negotiated_caps.contains(&Capability::EngramTerminology) {
                    Err((
                        ErrorCode::Forbidden,
                        "terminology RPCs require ScopedRequest with verified ScopeAssertion"
                            .to_owned(),
                    ))
                } else {
                    Err((
                        ErrorCode::UnsupportedCapability,
                        "engram_terminology capability not negotiated".to_owned(),
                    ))
                }
            } else {
                let mut guard = core.lock().await;
                guard.dispatch(base_scope, req.body)
            };
            let reply = match result {
                Ok(body) => EngramServerFrame::Response(ResponseEnvelope { id: req.id, body }),
                Err((code, msg)) => {
                    let retryable = matches!(code, ErrorCode::Unavailable | ErrorCode::TimedOut);
                    EngramServerFrame::Error(ErrorFrame::request(req.id, code, msg, retryable))
                }
            };
            write_frame_async(writer, &reply).await
        }
        EngramClientFrame::ScopedRequest {
            id,
            assertion,
            body,
        } => {
            let result = if is_terminology_request(&body)
                && !negotiated_caps.contains(&Capability::EngramTerminology)
            {
                Err((
                    ErrorCode::UnsupportedCapability,
                    "engram_terminology capability not negotiated".to_owned(),
                ))
            } else {
                let mut guard = core.lock().await;
                let scope_res = if matches!(&*body, EngramRequest::VaultList) {
                    intersect_vault_list_scope(
                        &guard.config,
                        &assertion,
                        &guard.gen_store,
                        now_unix_secs(),
                    )
                } else {
                    intersect_vault_scope(
                        &guard.config,
                        &assertion,
                        &guard.gen_store,
                        now_unix_secs(),
                    )
                };
                match scope_res {
                    Ok(scoped) => guard.dispatch(&scoped, *body),
                    Err(e) => Err((e.code, e.message)),
                }
            };
            let reply = match result {
                Ok(resp) => EngramServerFrame::Response(ResponseEnvelope { id, body: resp }),
                Err((code, msg)) => {
                    let retryable = matches!(code, ErrorCode::Unavailable | ErrorCode::TimedOut);
                    EngramServerFrame::Error(ErrorFrame::request(id, code, msg, retryable))
                }
            };
            write_frame_async(writer, &reply).await
        }
        EngramClientFrame::Subscribe(sub) => {
            let guard = core.lock().await;
            let scope = if let Some(assertion) = &sub.scope_assertion {
                match intersect_vault_scope(
                    &guard.config,
                    assertion,
                    &guard.gen_store,
                    now_unix_secs(),
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        drop(guard);
                        let retryable = matches!(e.code, ErrorCode::Unavailable);
                        return write_frame_async(
                            writer,
                            &EngramServerFrame::Error(ErrorFrame::request(
                                sub.id, e.code, e.message, retryable,
                            )),
                        )
                        .await;
                    }
                }
            } else {
                base_scope.clone()
            };
            let is_visible = guard.subscription_is_visible(&scope, &sub.target);
            let plan = evaluate_server_resume(
                sub.after,
                guard.event_log.min_retained(),
                guard.event_log.high_water(),
                is_visible,
            );
            let sub_id = SubscriptionId(*next_sub_id);
            *next_sub_id += 1;
            match plan {
                ServerResumePlan::NotFound => {
                    drop(guard);
                    write_frame_async(
                        writer,
                        &EngramServerFrame::Error(ErrorFrame::request(
                            sub.id,
                            ErrorCode::NotFound,
                            "subscription target not found",
                            false,
                        )),
                    )
                    .await
                }
                ServerResumePlan::ReplayAfter(cursor) => {
                    let events: Vec<StoredEvent> = guard
                        .event_log
                        .events_after(cursor)
                        .into_iter()
                        .filter(|ev| {
                            guard.event_matches_subscription(&scope, &sub.target, &ev.event)
                        })
                        .collect();
                    drop(guard);
                    write_frame_async(
                        writer,
                        &EngramServerFrame::Subscribed {
                            id: sub.id,
                            ack: SubscribedAck {
                                subscription_id: sub_id,
                                resumed: true,
                            },
                        },
                    )
                    .await?;
                    let mut last = Some(cursor);
                    for ev in events {
                        let previous = last;
                        last = Some(ev.sequence);
                        write_frame_async(
                            writer,
                            &EngramServerFrame::Event(EventEnvelope {
                                subscription_id: sub_id,
                                sequence: ev.sequence,
                                previous,
                                body: ev.event,
                            }),
                        )
                        .await?;
                    }
                    active_subs.insert(
                        sub_id,
                        ActiveSub {
                            scope,
                            target: sub.target,
                            last_delivered: last,
                        },
                    );
                    Ok(())
                }
                ServerResumePlan::SnapshotAt { snapshot_at, .. } => {
                    let snapshot = guard.build_snapshot(&scope, &sub.target);
                    drop(guard);
                    write_frame_async(
                        writer,
                        &EngramServerFrame::Subscribed {
                            id: sub.id,
                            ack: SubscribedAck {
                                subscription_id: sub_id,
                                resumed: false,
                            },
                        },
                    )
                    .await?;
                    write_frame_async(
                        writer,
                        &EngramServerFrame::Snapshot(SnapshotEnvelope {
                            subscription_id: sub_id,
                            at_sequence: snapshot_at,
                            body: snapshot,
                        }),
                    )
                    .await?;
                    active_subs.insert(
                        sub_id,
                        ActiveSub {
                            scope,
                            target: sub.target,
                            last_delivered: snapshot_at,
                        },
                    );
                    Ok(())
                }
            }
        }
        EngramClientFrame::Unsubscribe {
            id,
            subscription_id,
        } => {
            active_subs.remove(&subscription_id);
            write_frame_async(
                writer,
                &EngramServerFrame::Unsubscribed {
                    id,
                    ack: UnsubscribedAck { subscription_id },
                },
            )
            .await
        }
    }
}
