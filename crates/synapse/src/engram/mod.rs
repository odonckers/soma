//! `engramd` durable knowledge, dual-scope Markdown documents, memory, and priming contracts.
//!
//! `engramd` exclusively owns:
//! 1. **Dual-scope Markdown Documents**:
//!    - Always-accessible mounted directories (`DocumentScope::Mounted`) configured on
//!      `engramd` and accessible across all workspaces at all times.
//!    - Workspace-specific documents (`DocumentScope::Workspace`) with Multica-style
//!      folder hierarchies, revisions, review comment threads, and visibility isolation.
//! 2. Rebuildable local search/cue indexing metadata.
//! 3. Seven-kind durable Markdown memories (`Fact`, `Episode`, `Intent`, `Skill`,
//!    `Trait`, `Narrative`, `Belief`), BM25 + cue recall, curation/supersession,
//!    spaced-use, triggers, dreaming, working-self, active-day clock, and canonical
//!    `+++` TOML-front-matter import/export.
//! 4. Budgeted early-turn Priming ([`priming`]).

pub mod authz;
pub mod priming;
pub mod terminology;

pub use authz::{
    ApprovalAttestation, DataClassification, DeclassificationRecord, IntegrityTier, MemoryCues,
    RecordAudience, ScopeAssertion, SensitiveTag, SourceRef, TaintLabel, VaultId, VaultKind,
    VaultPerm, issuer_heartbeat_signing_bytes, normalize_vault_perms,
    policy_invalidation_signing_bytes,
};
pub use terminology::{
    DEFAULT_GLOSSARY_PRIORITY, DEFAULT_TERMINOLOGY_LIST_LIMIT, GlossaryTier,
    TermConflictDiagnostic, TermMatchKind, TermProvenance, TermRecord, TermStatus, TermSummary,
    terminology_upsert_payload_sha256,
};

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelopes::{
    EventEnvelope, PingFrame, PongFrame, RequestEnvelope, ResponseEnvelope, ResyncFrame,
    SnapshotEnvelope, SubscribedAck, UnsubscribedAck,
};
use crate::error::ErrorFrame;
use crate::handshake::{ClientHello, ServerHello};
use crate::ids::{
    CommandId, DaemonName, DocId, FolderId, HostId, ItemId, MemoryId, MountId, RelativeDocPath,
    RequestId, Sequence, SubscriptionId, TermId, Timestamp, WorkspaceId,
};
use crate::visibility::{DocumentScope, MindScope, Origin, WorkspaceDocVisibility};

use self::priming::{PrimeAnswer, PrimeRequest};

/// Top-level frame sent by a client connected to `engramd`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum EngramClientFrame {
    /// Initial handshake frame (must be sent first).
    Hello(ClientHello),
    /// Typed RPC request.
    Request(RequestEnvelope<EngramRequest>),
    /// Typed RPC request carrying an Ed25519-signed `ScopeAssertion` envelope.
    ScopedRequest {
        id: RequestId,
        assertion: Box<ScopeAssertion>,
        body: Box<EngramRequest>,
    },
    /// Establish a live subscription against `engramd` state.
    Subscribe(EngramSubscribeRequest),
    /// Close an active subscription.
    Unsubscribe {
        id: RequestId,
        subscription_id: SubscriptionId,
    },
    /// Keepalive ping.
    Ping(PingFrame),
    /// Keepalive pong.
    Pong(PongFrame),
}

/// Top-level frame sent by `engramd` to a connected client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum EngramServerFrame {
    /// Handshake reply.
    Hello(ServerHello),
    /// Typed RPC response.
    Response(ResponseEnvelope<EngramResponse>),
    /// Subscription established acknowledgment.
    Subscribed { id: RequestId, ack: SubscribedAck },
    /// Subscription closed acknowledgment.
    Unsubscribed { id: RequestId, ack: UnsubscribedAck },
    /// Authoritative subscription snapshot.
    Snapshot(SnapshotEnvelope<EngramSnapshot>),
    /// Durable sparse event-log entry.
    Event(EventEnvelope<EngramEvent>),
    /// Server-mandated resync signal.
    Resync(ResyncFrame),
    /// Connection-fatal (`id: None`) or request-scoped (`id: Some`) error frame.
    Error(ErrorFrame),
    /// Keepalive ping.
    Ping(PingFrame),
    /// Keepalive pong.
    Pong(PongFrame),
}

/// Targets clients can subscribe to on `engramd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum EngramSubscriptionTarget {
    /// Dual-scope document and folder change stream.
    Docs { scope: DocScopeQuery },
    /// Memory curation/update stream for an authorized mind.
    Memories { mind: MindScope },
    /// Shared terminology update/delete stream for authorized Vaults.
    Terminology {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<VaultId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<WorkspaceId>,
    },
}

/// Request to open an `engramd` subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EngramSubscribeRequest {
    pub id: RequestId,
    pub target: EngramSubscriptionTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Sequence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_assertion: Option<Box<ScopeAssertion>>,
}

/// Descriptor for an always-accessible mounted Markdown directory on `engramd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MountDescriptor {
    pub mount_id: MountId,
    pub slug: String,
    pub display_name: String,
    pub read_only: bool,
    pub indexed: bool,
    pub root_fingerprint: String,
}

/// Folder node in a workspace-scoped document hierarchy (cycle-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DocFolder {
    pub folder_id: FolderId,
    pub workspace_id: WorkspaceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_folder_id: Option<FolderId>,
    pub name: String,
    pub visibility: WorkspaceDocVisibility,
    pub revision: u64,
}

/// Scope selector for listing, searching, or subscribing to `engramd` documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum DocScopeQuery {
    /// Always-accessible mounted directory (optionally narrowed by relative prefix).
    Mounted {
        mount_id: MountId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<RelativeDocPath>,
    },
    /// Workspace-specific documents (optionally narrowed to a folder).
    Workspace {
        workspace_id: WorkspaceId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder_id: Option<FolderId>,
    },
    /// Union of all mounted directories plus the active workspace's documents (if supplied).
    AllAccessible {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<WorkspaceId>,
    },
}

/// Lightweight document metadata record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DocSummary {
    pub doc_id: DocId,
    pub scope: DocumentScope,
    pub title: String,
    pub revision: u64,
    pub content_sha256: String,
    pub updated_at: Timestamp,
    pub updated_by: String,
}

/// Full Markdown document record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DocRecord {
    pub doc_id: DocId,
    pub scope: DocumentScope,
    pub title: String,
    pub markdown_body: String,
    #[serde(default)]
    pub front_matter: BTreeMap<String, String>,
    pub revision: u64,
    pub content_sha256: String,
    pub updated_at: Timestamp,
    pub updated_by: String,
}

/// Document search hit with matched snippet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DocSearchHit {
    pub summary: DocSummary,
    pub snippet: String,
    pub score_micro: u32,
}

/// Historical revision entry for a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DocRevisionEntry {
    pub revision: u64,
    pub content_sha256: String,
    pub updated_at: Timestamp,
    pub updated_by: String,
    pub summary: String,
}

/// Inline review comment attached to a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DocComment {
    pub comment_id: ItemId,
    pub doc_id: DocId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_comment_id: Option<ItemId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    pub origin: Origin,
    pub body: String,
    pub resolved: bool,
    pub created_at: Timestamp,
}

/// Seven durable memory kinds owned by `engramd`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    Fact,
    Episode,
    Intent,
    Skill,
    Trait,
    Narrative,
    Belief,
}

/// Durable Markdown memory record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MemoryRecord {
    pub id: MemoryId,
    pub kind: MemoryKind,
    pub mind: MindScope,
    pub content: String,
    pub source_type: String,
    pub source_trust: String,
    pub written_by: String,
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<MemoryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<Timestamp>,
    pub use_count: u32,
    pub recorded_at: Timestamp,
    pub revision: u64,
}

/// Recall search hit returned by BM25 + cue retrieval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MemoryRecallHit {
    pub memory: MemoryRecord,
    pub score_micro: u32,
    pub matched_cues: Vec<String>,
}

/// Trigger rule stored by `engramd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TriggerRecord {
    pub trigger_id: ItemId,
    pub mind: MindScope,
    pub cue_pattern: String,
    pub action: String,
    pub enabled: bool,
}

/// Working-self snapshot maintained by `engramd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkingSelfRecord {
    pub mind: MindScope,
    pub summary: String,
    pub active_day: String,
    pub revision: u64,
}

/// Typed RPC requests accepted by `engramd`.
#[allow(clippy::large_enum_variant)]
/// Authorized metadata descriptor for a configured Engram Vault (`VaultList`).
///
/// Never exposes host filesystem paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EngramVaultSummary {
    pub vault_id: VaultId,
    pub slug: String,
    pub display_name: String,
    pub vault_kind: VaultKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_id: Option<MountId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    pub read_only: bool,
    pub indexed: bool,
    pub effective_perms: BTreeSet<VaultPerm>,
    pub max_classification: DataClassification,
    pub write_policy: String,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum EngramRequest {
    // --- Dual-scope Markdown Documents ---
    MountList,
    VaultList,
    DocList {
        query: DocScopeQuery,
    },
    DocGet {
        doc_id: DocId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_workspace: Option<WorkspaceId>,
    },
    DocSearch {
        scope: DocScopeQuery,
        query: String,
        limit: u32,
    },
    DocCreate {
        command_id: CommandId,
        scope: DocumentScope,
        title: String,
        markdown_body: String,
        #[serde(default)]
        front_matter: BTreeMap<String, String>,
    },
    DocEdit {
        command_id: CommandId,
        doc_id: DocId,
        base_revision: u64,
        old_text: String,
        new_text: String,
    },
    DocUpdate {
        command_id: CommandId,
        doc_id: DocId,
        base_revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        markdown_body: String,
        #[serde(default)]
        front_matter: BTreeMap<String, String>,
    },
    DocMove {
        command_id: CommandId,
        doc_id: DocId,
        base_revision: u64,
        target_scope: DocumentScope,
    },
    DocHistory {
        doc_id: DocId,
        limit: u32,
    },
    DocRestore {
        command_id: CommandId,
        doc_id: DocId,
        base_revision: u64,
        target_revision: u64,
    },
    FolderList {
        workspace_id: WorkspaceId,
    },
    FolderCreate {
        command_id: CommandId,
        workspace_id: WorkspaceId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_folder_id: Option<FolderId>,
        name: String,
        visibility: WorkspaceDocVisibility,
    },
    FolderRename {
        command_id: CommandId,
        folder_id: FolderId,
        base_revision: u64,
        name: String,
    },
    FolderDelete {
        command_id: CommandId,
        folder_id: FolderId,
        base_revision: u64,
    },
    DocCommentList {
        doc_id: DocId,
    },
    DocCommentAdd {
        command_id: CommandId,
        doc_id: DocId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_comment_id: Option<ItemId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        anchor: Option<String>,
        body: String,
    },
    DocCommentResolve {
        command_id: CommandId,
        doc_id: DocId,
        comment_id: ItemId,
        resolved: bool,
    },
    // --- Shared Terminology & Context-Aware Glossaries ---
    LookupTerm {
        #[serde(default)]
        term: Option<String>,
        #[serde(default)]
        workspace_id: Option<WorkspaceId>,
        #[serde(default)]
        vault_id: Option<VaultId>,
        #[serde(default)]
        term_id: Option<TermId>,
        #[serde(default)]
        include_shadowed: bool,
    },
    ListTerminology {
        #[serde(default)]
        vault_id: Option<VaultId>,
        #[serde(default)]
        tier: Option<GlossaryTier>,
        #[serde(default)]
        workspace_id: Option<WorkspaceId>,
        #[serde(default)]
        query: Option<String>,
        #[serde(default)]
        include_candidates: bool,
        #[serde(default)]
        cursor: Option<String>,
        #[serde(default = "default_terminology_list_limit")]
        limit: u32,
    },
    UpsertTerm {
        command_id: CommandId,
        vault_id: VaultId,
        #[serde(default)]
        term_id: Option<TermId>,
        #[serde(default)]
        base_revision: Option<u64>,
        term: String,
        #[serde(default)]
        aliases: Option<Vec<String>>,
        definition: String,
        #[serde(default)]
        markdown_body: Option<String>,
        #[serde(default)]
        examples: Option<Vec<String>>,
        #[serde(default)]
        see_also: Option<Vec<String>>,
        #[serde(default)]
        case_sensitive: Option<bool>,
        #[serde(default)]
        acronym: Option<bool>,
        #[serde(default)]
        classification: Option<DataClassification>,
        #[serde(default)]
        audience: Option<RecordAudience>,
    },
    // --- Durable Memories, Recall, Priming, & Curation ---
    Remember {
        command_id: CommandId,
        kind: MemoryKind,
        mind: MindScope,
        content: String,
        source_type: String,
        source_trust: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        valid_to: Option<Timestamp>,
        #[serde(default)]
        payload: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<VaultId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel_id: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        subject_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "MemoryCues::is_empty")]
        cues: MemoryCues,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        outcome_signals: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        triggers: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        derived_from: Vec<MemoryId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        classification: Option<DataClassification>,
    },
    Recall {
        query: String,
        mind: MindScope,
        #[serde(default)]
        kinds: Vec<MemoryKind>,
        limit: u32,
    },
    GetMemory {
        id: MemoryId,
    },
    ListMemories {
        mind: MindScope,
        #[serde(default)]
        kinds: Vec<MemoryKind>,
        limit: u32,
    },
    PatchMemory {
        command_id: CommandId,
        id: MemoryId,
        base_revision: u64,
        content: String,
    },
    SupersedeMemory {
        command_id: CommandId,
        old_id: MemoryId,
        new_content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    SetMemoryPinned {
        command_id: CommandId,
        id: MemoryId,
        pinned: bool,
    },
    ForgetMemory {
        command_id: CommandId,
        id: MemoryId,
    },
    RecordSpacedUse {
        command_id: CommandId,
        ids: Vec<MemoryId>,
    },
    Prime(PrimeRequest),
    ExportMarkdown {
        mind: MindScope,
    },
    ImportMarkdown {
        command_id: CommandId,
        mind: MindScope,
        toml_markdown_bundle: String,
    },
    ListTriggers {
        mind: MindScope,
    },
    RunDream {
        command_id: CommandId,
        mind: MindScope,
    },
    GetWorkingSelf {
        mind: MindScope,
    },
    GetActiveClock {
        mind: MindScope,
    },
    // --- Operational, Working-Self, Clock, & Revocation ---
    Health,
    SetWorkingSelf {
        command_id: CommandId,
        mind: MindScope,
        goals: Vec<String>,
    },
    AdvanceActiveClock {
        command_id: CommandId,
        mind: MindScope,
        calendar_day: String,
    },
    InvalidatePolicyGeneration {
        command_id: CommandId,
        issuer_host_id: HostId,
        issuer_pubkey: String,
        min_generation: u64,
        issued_at: Timestamp,
        ed25519_sig: String,
    },
    IssuerHeartbeat {
        issuer_host_id: HostId,
        issuer_pubkey: String,
        policy_generation: u64,
        issued_at: Timestamp,
        ed25519_sig: String,
    },
}

/// Typed RPC responses returned by `engramd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum EngramResponse {
    Mounts {
        mounts: Vec<MountDescriptor>,
    },
    Vaults {
        server_id: Uuid,
        vaults: Vec<EngramVaultSummary>,
    },
    DocSummaries {
        docs: Vec<DocSummary>,
    },
    Doc {
        doc: DocRecord,
    },
    DocSearchHits {
        hits: Vec<DocSearchHit>,
    },
    DocHistory {
        entries: Vec<DocRevisionEntry>,
    },
    Folders {
        folders: Vec<DocFolder>,
    },
    Folder {
        folder: DocFolder,
    },
    FolderDeleted {
        folder_id: FolderId,
    },
    DocComments {
        comments: Vec<DocComment>,
    },
    DocComment {
        comment: DocComment,
    },
    TermLookup {
        effective: Option<TermRecord>,
        shadowed: Vec<TermSummary>,
    },
    TerminologyList {
        items: Vec<TermSummary>,
        conflicts: Vec<TermConflictDiagnostic>,
        next_cursor: Option<String>,
    },
    TermUpserted {
        record: TermRecord,
        status: TermStatus,
    },
    Memory {
        memory: MemoryRecord,
    },
    Memories {
        memories: Vec<MemoryRecord>,
    },
    RecallHits {
        hits: Vec<MemoryRecallHit>,
    },
    Forgotten {
        id: MemoryId,
    },
    SpacedUseRecorded {
        count: u32,
    },
    Prime(PrimeAnswer),
    MarkdownBundle {
        bundle: String,
        record_count: u32,
    },
    Triggers {
        triggers: Vec<TriggerRecord>,
    },
    DreamScheduled {
        mind: MindScope,
        completed_at: Timestamp,
    },
    WorkingSelf {
        working_self: WorkingSelfRecord,
    },
    ActiveClock {
        mind: MindScope,
        active_day: String,
    },
    Health {
        status: String,
        server_name: DaemonName,
        version: String,
        policy_version: String,
        vault_count: u32,
        min_policy_generations: BTreeMap<HostId, u64>,
    },
    PolicyGenerationInvalidated {
        issuer_host_id: HostId,
        min_generation: u64,
    },
    IssuerHeartbeatAck {
        issuer_host_id: HostId,
        min_policy_generation: u64,
    },
}

/// Authoritative snapshot payloads emitted by `engramd` subscriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EngramSnapshot {
    Docs {
        mounts: Vec<MountDescriptor>,
        folders: Vec<DocFolder>,
        docs: Vec<DocSummary>,
    },
    Memories {
        mind: MindScope,
        memories: Vec<MemoryRecord>,
    },
    Terminology {
        items: Vec<TermSummary>,
        conflicts: Vec<TermConflictDiagnostic>,
    },
}

/// Durable sparse event payloads emitted by `engramd` subscriptions.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EngramEvent {
    DocUpdated {
        summary: DocSummary,
    },
    DocDeleted {
        doc_id: DocId,
        scope: DocumentScope,
    },
    FolderUpdated {
        folder: DocFolder,
    },
    FolderDeleted {
        folder_id: FolderId,
        workspace_id: WorkspaceId,
    },
    DocCommentAdded {
        comment: DocComment,
    },
    MemoryUpdated {
        memory: MemoryRecord,
    },
    MemoryForgotten {
        id: MemoryId,
        mind: MindScope,
    },
    MountChanged {
        mount: MountDescriptor,
    },
    TerminologyUpdated {
        vault_id: VaultId,
        summary: TermSummary,
    },
    TerminologyDeleted {
        vault_id: VaultId,
        term_id: TermId,
    },
}

fn default_terminology_list_limit() -> u32 {
    DEFAULT_TERMINOLOGY_LIST_LIMIT
}
