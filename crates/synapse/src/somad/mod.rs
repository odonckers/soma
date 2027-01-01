//! `somad` live-orchestration wire protocol contracts.
//!
//! `somad` exclusively owns live orchestration: federated hosts and bots,
//! workspaces, projects, workflows/status columns, issues/sub-issues/stages,
//! task runs & sequenced logs, directional peer handoffs, issue-grouped inbox,
//! single-flight approvals, chat/sessions/threads with credit-gated turn deltas,
//! squads, autopilots, device pairing, activity log queries, and a stateless
//! `EngramDocGateway` proxy envelope. It stores zero Markdown docs or memories.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::engram::authz::{DataClassification, IntegrityTier, RecordAudience, VaultId};
use crate::engram::terminology::{
    DEFAULT_TERMINOLOGY_LIST_LIMIT, GlossaryTier, TermConflictDiagnostic, TermRecord, TermStatus,
    TermSummary,
};
use crate::engram::{VaultKind, VaultPerm};
use crate::envelopes::{
    EventEnvelope, PingFrame, PongFrame, RequestEnvelope, ResponseEnvelope, ResyncFrame,
    SnapshotEnvelope, SubscribedAck, UnsubscribedAck,
};
use crate::error::ErrorFrame;
use crate::handshake::{Capability, ClientHello, ServerHello};
use crate::ids::{
    AgentSlug, ApprovalId, AutopilotId, BotId, CommandId, DaemonName, DocId, FolderId, HostId,
    IssueId, IssueKey, ItemId, MountId, PersonId, ProjectId, QualifiedAddress, RelativeDocPath,
    RequestId, RunId, Sequence, SessionId, SquadId, SubscriptionId, TermId, ThreadId, Timestamp,
    TurnId, WorkspaceId,
};
use crate::tracker::{
    CommentVisibility, CreateIntentResolution, ExternalCreateIntentState,
    ExternalCreateIntentSummary, ExternalIssueRef, IssueSyncState, ProjectTrackerSummary,
    TrackerHealth,
};
use crate::visibility::{ContactVisibility, DocumentScope, Origin};

/// Top-level frame sent by a client connected to `somad`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum SomadClientFrame {
    /// Initial handshake frame (must be sent first).
    Hello(ClientHello),
    /// Typed RPC request.
    Request(RequestEnvelope<SomadRequest>),
    /// Establish a live event-sourced subscription.
    Subscribe(SomadSubscribeRequest),
    /// Close an active subscription.
    Unsubscribe {
        id: RequestId,
        subscription_id: SubscriptionId,
    },
    /// Grant ephemeral `TurnDelta` credits to an active subscription.
    GrantCredits {
        subscription_id: SubscriptionId,
        credits: u32,
    },
    /// Keepalive ping.
    Ping(PingFrame),
    /// Keepalive pong.
    Pong(PongFrame),
}

/// Top-level frame sent by `somad` to a connected client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum SomadServerFrame {
    /// Handshake reply.
    Hello(ServerHello),
    /// Typed RPC response.
    Response(ResponseEnvelope<SomadResponse>),
    /// Subscription established acknowledgment.
    Subscribed { id: RequestId, ack: SubscribedAck },
    /// Subscription closed acknowledgment.
    Unsubscribed { id: RequestId, ack: UnsubscribedAck },
    /// Authoritative subscription snapshot.
    Snapshot(SnapshotEnvelope<SomadSnapshot>),
    /// Durable sparse event-log entry.
    Event(EventEnvelope<SomadEvent>),
    /// Ephemeral credit-gated streaming turn delta (dropped at 0 credits).
    TurnDelta(TurnDeltaFrame),
    /// Server-mandated resync signal.
    Resync(ResyncFrame),
    /// Connection-fatal (`id: None`) or request-scoped (`id: Some`) error frame.
    Error(ErrorFrame),
    /// Keepalive ping.
    Ping(PingFrame),
    /// Keepalive pong.
    Pong(PongFrame),
}

/// Targets that clients can subscribe to on `somad`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum SomadSubscriptionTarget {
    /// Directory of hosts, bots, presence, and capabilities.
    Directory,
    /// Workspace-scoped projects, workflows, and saved views.
    Workspace { workspace_id: WorkspaceId },
    /// Live board/issue updates for a project.
    Project { project_id: ProjectId },
    /// Single issue detail, comments, properties, and run status.
    Issue { issue_id: IssueId },
    /// Dense sequenced log stream for a single run (`run_seq: 1..`).
    RunLog { run_id: RunId },
    /// Issue-grouped inbox for the authenticated principal.
    Inbox,
    /// Single-flight pending approval queue.
    Approvals,
    /// Chat/session/thread timeline and credit-gated `TurnDelta` stream.
    Thread { thread_id: ThreadId },
    /// Squads and autopilots within a workspace.
    Automation { workspace_id: WorkspaceId },
    /// Federated peer handoffs.
    PeerHandoffs,
    /// Pre-filtered multi-host catalog of bots, squads, workspaces, Spaces, and Vaults.
    Catalog {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        workspaces_by_host: BTreeMap<HostId, WorkspaceId>,
    },
}

/// Client request to open a `somad` subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SomadSubscribeRequest {
    /// Correlation request ID.
    pub id: RequestId,
    /// Target stream.
    pub target: SomadSubscriptionTarget,
    /// Optional last durably applied sequence cursor for delta resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Sequence>,
    /// Initial ephemeral `TurnDelta` credit allowance (for `Thread` streams).
    #[serde(default)]
    pub initial_credits: u32,
}

/// Live presence state for a host or bot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    Online,
    Busy,
    Idle,
    Offline,
    Unknown,
}

/// Federated host descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HostDescriptor {
    pub host_id: HostId,
    pub daemon_name: DaemonName,
    pub presence: Presence,
    pub capabilities: BTreeSet<Capability>,
    pub last_heartbeat_at: Option<Timestamp>,
}

/// Bot/agent directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotDescriptor {
    pub bot_id: BotId,
    pub slug: AgentSlug,
    pub address: QualifiedAddress,
    pub display_name: String,
    pub visibility: ContactVisibility,
    pub presence: Presence,
    pub host_id: HostId,
    pub capabilities: BTreeSet<Capability>,
}

/// Workspace summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkspaceRecord {
    pub workspace_id: WorkspaceId,
    pub slug: String,
    pub display_name: String,
    pub revision: u64,
}

/// Git execution mode configured for a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    InPlace,
    Worktree,
}

/// External resource pointer attached to a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectResource {
    pub kind: String,
    pub label: String,
    pub locator: String,
}

/// Saved view definition for a project board/list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SavedView {
    pub view_id: String,
    pub name: String,
    pub filter_expr: String,
}

/// Project record owned by `somad`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectRecord {
    pub project_id: ProjectId,
    pub workspace_id: WorkspaceId,
    pub key_prefix: String,
    pub name: String,
    pub execution_mode: ExecutionMode,
    pub resources: Vec<ProjectResource>,
    pub saved_views: Vec<SavedView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead_thread_id: Option<ThreadId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_chat: Option<ProjectChatBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracker_binding: Option<ProjectTrackerSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracker_health: Option<TrackerHealth>,
    pub revision: u64,
}

/// Node-verified private project chat binding scoped to the authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectChatBinding {
    pub project_id: ProjectId,
    pub workspace_id: WorkspaceId,
    pub session_id: SessionId,
    pub thread_id: ThreadId,
    pub lead_bot_id: BotId,
    pub lead_bot_slug: AgentSlug,
    pub lead_display_name: String,
    pub peer_tainted: bool,
    pub policy_generation: u64,
}

/// Workflow status column definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowColumn {
    pub key: String,
    pub label: String,
    pub category: String,
    pub position: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_bot: Option<BotId>,
    pub starts_run_on_enter: bool,
    pub allowed_next: Vec<String>,
}

/// Project-ordered workflow definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowDefinition {
    pub project_id: ProjectId,
    pub name: String,
    pub columns: Vec<WorkflowColumn>,
    pub revision: u64,
}

/// Preview of what entering a target status column will trigger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TransitionPreview {
    pub issue_id: IssueId,
    pub from_status: String,
    pub to_status: String,
    pub starts_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_bot: Option<BotId>,
}

/// Issue priority level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IssuePriority {
    Urgent,
    High,
    Medium,
    Low,
    None,
}

/// Issue or sub-issue record with stage ordering and custom properties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IssueRecord {
    pub issue_id: IssueId,
    pub key: IssueKey,
    pub project_id: ProjectId,
    pub title: String,
    pub description: String,
    pub status: String,
    pub priority: IssuePriority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<IssueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<u32>,
    #[serde(default)]
    pub blocked_by: Vec<IssueId>,
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<ExternalIssueRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub human_assignees: Vec<PersonId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_assignee: Option<BotId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "is_default_sync_state")]
    pub sync_state: IssueSyncState,
    #[serde(
        default = "default_source_integrity_human",
        skip_serializing_if = "is_default_source_integrity_human"
    )]
    pub source_integrity: IntegrityTier,
    pub revision: u64,
    pub updated_at: Timestamp,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_sync_state(state: &IssueSyncState) -> bool {
    *state == IssueSyncState::Native
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_comment_visibility(vis: &CommentVisibility) -> bool {
    *vis == CommentVisibility::Public
}

fn default_source_integrity_human() -> IntegrityTier {
    IntegrityTier::T1VerifiedHuman
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_source_integrity_human(tier: &IntegrityTier) -> bool {
    *tier == IntegrityTier::T1VerifiedHuman
}

/// One-click reply action attached to an issue comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ReplyAction {
    SetStatus { status: String },
    Assign { assignee: Option<String> },
    SetPriority { priority: IssuePriority },
    ResolveThread,
}

/// Threaded issue comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IssueComment {
    pub comment_id: ItemId,
    pub issue_id: IssueId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_comment_id: Option<ItemId>,
    pub origin: Origin,
    pub body: String,
    #[serde(default)]
    pub actions: Vec<ReplyAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_comment_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_default_comment_visibility")]
    pub visibility: CommentVisibility,
    #[serde(default, skip_serializing_if = "is_default_sync_state")]
    pub sync_state: IssueSyncState,
    #[serde(
        default = "default_source_integrity_human",
        skip_serializing_if = "is_default_source_integrity_human"
    )]
    pub source_integrity: IntegrityTier,
    pub created_at: Timestamp,
}

/// Lifecycle state of a single agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

/// Live agent execution record (independent of issue status per design §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskRunRecord {
    pub run_id: RunId,
    pub issue_id: IssueId,
    pub bot_id: BotId,
    pub host_id: HostId,
    pub state: RunState,
    pub started_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    pub latest_run_seq: u64,
}

/// Single dense-sequenced log line (`run_seq: 1..`) rendered as inert text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunLogLine {
    pub run_id: RunId,
    pub run_seq: u64,
    pub stream: String,
    pub text: String,
    pub timestamp: Timestamp,
}

/// Directional authorization class for cross-bot and cross-server handoffs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HandoffDirection {
    Upward,
    Lateral,
    Downward,
    CrossServer,
}

/// Status of a federated peer handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HandoffStatus {
    PendingReview,
    Accepted,
    Rejected,
    Completed,
    Revoked,
}

/// Cross-bot / cross-server handoff record with single-use review challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PeerHandoffRecord {
    pub handoff_id: ItemId,
    pub direction: HandoffDirection,
    pub from: QualifiedAddress,
    pub to: QualifiedAddress,
    pub issue_id: IssueId,
    pub origin: Origin,
    pub status: HandoffStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_challenge_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_hash: Option<String>,
    pub updated_at: Timestamp,
}

/// Issue-grouped inbox entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InboxItem {
    pub issue_id: IssueId,
    pub issue_key: IssueKey,
    pub title: String,
    pub unread: bool,
    pub archived: bool,
    pub subscribed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_until: Option<Timestamp>,
    pub latest_sequence: Sequence,
}

/// Inbox mutations supported by `somad`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum InboxMutation {
    MarkRead {
        issue_id: IssueId,
        through_sequence: Sequence,
    },
    MarkUnread {
        issue_id: IssueId,
    },
    Archive {
        issue_id: IssueId,
    },
    Snooze {
        issue_id: IssueId,
        until: Timestamp,
    },
    SetSubscribed {
        issue_id: IssueId,
        subscribed: bool,
    },
}

/// Decision state for a single-flight approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Expired,
}

/// Authoritative approval record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalRecord {
    pub approval_id: ApprovalId,
    pub requester: QualifiedAddress,
    pub host_id: HostId,
    pub requested_action: String,
    pub scope: String,
    pub consequences: String,
    pub state: ApprovalState,
    pub revision: u64,
    pub expires_at: Timestamp,
}

/// Explicit approval decision submitted with `CommandId` idempotency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
}

/// Ephemeral streaming turn delta frame (gated by `CreditWindow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TurnDeltaFrame {
    pub subscription_id: SubscriptionId,
    pub thread_id: ThreadId,
    pub turn_id: TurnId,
    pub item_id: ItemId,
    pub chunk_index: u32,
    pub text_delta: String,
}

/// Scope discriminator for chat sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum SessionKind {
    Standing {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bot_id: Option<BotId>,
    },
    ProjectChat {
        workspace_id: WorkspaceId,
        project_id: ProjectId,
        lead_bot_id: BotId,
    },
}

impl Default for SessionKind {
    fn default() -> Self {
        Self::Standing { bot_id: None }
    }
}

/// Session and thread descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionRecord {
    pub session_id: SessionId,
    pub thread_id: ThreadId,
    pub title: String,
    pub peer_tainted: bool,
    pub latest_sequence: Sequence,
    #[serde(default)]
    pub kind: SessionKind,
}

/// Durable committed turn returned in thread snapshots and history RPCs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TurnRecord {
    pub turn_id: TurnId,
    pub thread_id: ThreadId,
    pub item_id: ItemId,
    pub origin: Origin,
    pub text: String,
    pub sequence: Sequence,
    pub created_at: Timestamp,
}

/// Squad dispatch mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SquadMode {
    Leader,
    Direct,
}

/// Squad record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SquadRecord {
    pub squad_id: SquadId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub mode: SquadMode,
    pub leader_bot_id: Option<BotId>,
    pub member_bot_ids: Vec<BotId>,
}

/// Autopilot schedule/trigger record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AutopilotRecord {
    pub autopilot_id: AutopilotId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub trigger: String,
    pub enabled: bool,
    pub target_bot_id: BotId,
}

/// Activity audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActivityEntry {
    pub sequence: Sequence,
    pub origin: Origin,
    pub action: String,
    pub summary: String,
    pub timestamp: Timestamp,
}

/// Stateless gateway request forwarded by `somad` to `engramd` for document references.
///
/// `somad` stores zero documents; when `engramd` is offline, `somad` returns
/// `ErrorCode::EngramUnavailable` so issue/chat surfaces remain usable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EngramDocGatewayRequest {
    ListMounts,
    GetDoc {
        doc_id: DocId,
        workspace_id: Option<WorkspaceId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_host_id: Option<HostId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<VaultId>,
    },
    ListDocs {
        workspace_id: Option<WorkspaceId>,
        mount_id: Option<MountId>,
        folder_id: Option<FolderId>,
        prefix: Option<RelativeDocPath>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_host_id: Option<HostId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<VaultId>,
    },
    SearchDocs {
        query: String,
        workspace_id: Option<WorkspaceId>,
        limit: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_host_id: Option<HostId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<VaultId>,
    },
}

/// Typed summary returned through `somad`'s stateless `EngramDocGateway`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayDocSummary {
    pub doc_id: DocId,
    pub scope: DocumentScope,
    pub title: String,
    pub revision: u64,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<HostId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<VaultId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_perms: Option<BTreeSet<VaultPerm>>,
}

/// Host-qualified resource identifier preventing cross-host slug/UUID collisions.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct HostQualifiedId {
    pub host_id: HostId,
    pub resource_id: Uuid,
}

/// Availability status for a host or bot in the authorized `Catalog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CatalogAvailability {
    Online,
    RecentlyLost,
    Offline,
    Unknown,
}

/// Independent per-host Engram service health in `CatalogHostEntry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EngramHealthStatus {
    Online,
    Unavailable,
    Disabled,
}

/// Bot workload hint in the authorized `Catalog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BotWorkload {
    Working,
    Queued,
    Idle,
}

/// Wire representation of caller's effective access tier on a bot.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveBotTierWire {
    Observe,
    Chat,
    Act,
    Approve,
}

/// Placement kind for a bot or squad within a Space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SpacePlacementKind {
    TeamFolder,
    Standalone,
}

/// Server-owned Space placement hint for a bot or squad.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpacePlacementHint {
    pub profile_id: Uuid,
    pub space_id: Uuid,
    pub placement: SpacePlacementKind,
}

/// Post-filter visible item counts for a Space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct CatalogCounts {
    pub bots: u32,
    pub squads: u32,
    pub vaults: u32,
}

/// Authoritative per-host row in `Catalog` (present even with zero visible resources).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CatalogHostEntry {
    pub host_id: HostId,
    pub daemon_name: DaemonName,
    pub availability: CatalogAvailability,
    pub engram_status: EngramHealthStatus,
    pub policy_generation: u64,
}

/// Host-owned workspace summary visible to the caller in `Catalog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CatalogWorkspaceEntry {
    pub host_id: HostId,
    pub workspace_id: WorkspaceId,
    pub slug: String,
    pub display_name: String,
    pub revision: u64,
}

/// Pre-filtered bot row in `Catalog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CatalogBotEntry {
    pub host_id: HostId,
    pub bot_id: BotId,
    pub address: QualifiedAddress,
    pub display_name: String,
    pub visibility: ContactVisibility,
    #[serde(default)]
    pub squad_ids: Vec<HostQualifiedId>,
    #[serde(default)]
    pub space_placements: Vec<SpacePlacementHint>,
    pub availability: CatalogAvailability,
    pub workload: BotWorkload,
    pub effective_tier: EffectiveBotTierWire,
    #[serde(default)]
    pub effective_actions: BTreeSet<String>,
    #[serde(default)]
    pub ask_before: BTreeSet<String>,
    #[serde(default)]
    pub capabilities: BTreeSet<Capability>,
    pub policy_generation: u64,
}

/// Pre-filtered squad/team row in `Catalog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CatalogSquadEntry {
    pub host_id: HostId,
    pub squad_id: SquadId,
    pub name: String,
    pub mode: SquadMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible_lead_bot_id: Option<HostQualifiedId>,
    #[serde(default)]
    pub visible_member_bot_ids: Vec<HostQualifiedId>,
    #[serde(default)]
    pub space_placements: Vec<SpacePlacementHint>,
    pub policy_generation: u64,
}

/// Pre-filtered Space summary row in `Catalog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CatalogSpaceEntry {
    pub profile_id: Uuid,
    pub space_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub source_host_ids: Vec<HostId>,
    pub visible_counts: CatalogCounts,
}

/// Authorized Vault ownership descriptor returned in `Catalog` and `ListVaults`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultOwnershipDescriptor {
    pub host_id: HostId,
    pub engram_server_id: Uuid,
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
    #[serde(default)]
    pub effective_perms: BTreeSet<VaultPerm>,
    pub max_classification: DataClassification,
    pub write_policy: String,
    pub policy_generation: u64,
}

/// Explicit bilateral grant summary carried on invites and `InviteAccepted` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthorizedGrantSummary {
    #[serde(default)]
    pub target_bots: Vec<String>,
    #[serde(default)]
    pub allowed_actions: BTreeSet<String>,
    pub max_tier: EffectiveBotTierWire,
    pub max_hops: u8,
    #[serde(default)]
    pub vault_ceiling: BTreeMap<String, BTreeSet<VaultPerm>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

/// Live status of a peer enrollment associated with an invite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InviteEnrollmentStatus {
    Active,
    Revoked,
}

/// Historical commit status for an invite redemption receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InviteReceiptStatus {
    Committed,
}

/// Stateless gateway request forwarded by `somad` to `engramd` for shared terminology.
///
/// `somad` stores zero terminology records; when `engramd` is offline, `somad` returns
/// `ErrorCode::EngramUnavailable` so issue/chat surfaces remain usable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EngramTerminologyGatewayRequest {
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
        #[serde(default = "default_gateway_terminology_limit")]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_id: Option<ApprovalId>,
    },
}

fn default_gateway_terminology_limit() -> u32 {
    DEFAULT_TERMINOLOGY_LIST_LIMIT
}

/// Wire representation of a bot's effective harness adapter kind.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKindWire {
    Deterministic,
    Antigravity,
    Codex,
    ClaudeCode,
    Opencode,
    MistralVibe,
}

/// Write-only per-bot provider command/args/env override sent over Synapse.
///
/// Custom `Debug` masks all `env` values as `"[REDACTED]"`.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct BotProviderOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for BotProviderOverride {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_env: std::collections::BTreeMap<&str, &str> = self
            .env
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("BotProviderOverride")
            .field("command", &self.command)
            .field("args", &self.args)
            .field("env", &redacted_env)
            .finish()
    }
}

/// Redacted provider override summary returned over Synapse and stored in WAL responses.
///
/// Exposes sorted `env_keys` only — never raw environment variable values.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ProviderOverrideSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub env_keys: BTreeSet<String>,
}

/// Redacted view of a bot's harness selection and effective 3-layer provider override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotHarnessConfigView {
    pub bot_id: BotId,
    pub slug: AgentSlug,
    pub policy_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub effective_kind: HarnessKindWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_override: Option<ProviderOverrideSummary>,
    pub effective_provider: ProviderOverrideSummary,
}

/// Typed RPC requests accepted by `somad`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum SomadRequest {
    ListHosts,
    ListBots,
    ResolveBot {
        query: String,
    },
    ListWorkspaces,
    ListProjects {
        workspace_id: WorkspaceId,
    },
    ResolveProjectChat {
        project_id: ProjectId,
    },
    GetWorkflow {
        project_id: ProjectId,
    },
    PreviewTransition {
        issue_id: IssueId,
        to_status: String,
    },
    GetIssue {
        issue_id: IssueId,
    },
    CreateIssue {
        command_id: CommandId,
        project_id: ProjectId,
        title: String,
        description: String,
        priority: IssuePriority,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_id: Option<IssueId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stage: Option<u32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        labels: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        human_assignees: Vec<PersonId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bot_assignee: Option<BotId>,
    },
    UpdateIssue {
        command_id: CommandId,
        issue_id: IssueId,
        base_revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        priority: Option<IssuePriority>,
        #[serde(default)]
        add_labels: Vec<String>,
        #[serde(default)]
        remove_labels: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        human_assignees: Option<Vec<PersonId>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bot_assignee: Option<BotId>,
        #[serde(default)]
        clear_bot_assignee: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_id: Option<IssueId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blocked_by: Option<Vec<IssueId>>,
    },
    TransitionIssue {
        command_id: CommandId,
        issue_id: IssueId,
        base_revision: u64,
        to_status: String,
    },
    AddComment {
        command_id: CommandId,
        issue_id: IssueId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_comment_id: Option<ItemId>,
        body: String,
        #[serde(default)]
        actions: Vec<ReplyAction>,
        #[serde(default, skip_serializing_if = "is_default_comment_visibility")]
        visibility: CommentVisibility,
    },
    SyncProject {
        command_id: CommandId,
        project_id: ProjectId,
    },
    ListCreateIntents {
        project_id: ProjectId,
    },
    ResolveCreateIntent {
        command_id: CommandId,
        intent_id: Uuid,
        resolution: CreateIntentResolution,
    },
    StartRun {
        command_id: CommandId,
        issue_id: IssueId,
        bot_id: BotId,
    },
    CancelRun {
        command_id: CommandId,
        run_id: RunId,
    },
    CreatePeerHandoff {
        command_id: CommandId,
        direction: HandoffDirection,
        to: QualifiedAddress,
        issue_id: IssueId,
    },
    ReviewPeerHandoff {
        command_id: CommandId,
        handoff_id: ItemId,
        challenge_id: String,
        accept: bool,
    },
    ApplyInboxMutation {
        command_id: CommandId,
        mutation: InboxMutation,
    },
    GetApproval {
        approval_id: ApprovalId,
    },
    DecideApproval {
        command_id: CommandId,
        approval_id: ApprovalId,
        base_revision: u64,
        decision: ApprovalDecision,
    },
    SendChatMessage {
        command_id: CommandId,
        thread_id: ThreadId,
        text: String,
    },
    ListSessions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<WorkspaceId>,
        limit: u32,
    },
    GetThreadHistory {
        thread_id: ThreadId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<Sequence>,
        limit: u32,
    },
    ListSquads {
        workspace_id: WorkspaceId,
    },
    ListAutopilots {
        workspace_id: WorkspaceId,
    },
    CreatePairingCode {
        command_id: CommandId,
        label: String,
    },
    QueryActivity {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<Sequence>,
        limit: u32,
        include_full: bool,
    },
    PruneActivity {
        command_id: CommandId,
        through_sequence: Sequence,
    },
    GetBotHarnessConfig {
        bot_id: BotId,
    },
    SetBotHarnessConfig {
        command_id: CommandId,
        bot_id: BotId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_policy_generation: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<String>,
        #[serde(default)]
        clear_profile: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        harness: Option<String>,
        #[serde(default)]
        clear_harness: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider: Option<BotProviderOverride>,
    },
    EngramDocGateway(EngramDocGatewayRequest),
    EngramTerminologyGateway(EngramTerminologyGatewayRequest),
    CreateInvite {
        command_id: CommandId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias_hint: Option<String>,
        endpoint: String,
        #[serde(default)]
        preapproved_circles: Vec<String>,
        preapproved_grants: AuthorizedGrantSummary,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default_space_hint: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bound_invitee: Option<Uuid>,
    },
    RevokeInvite {
        command_id: CommandId,
        invite_id: Uuid,
    },
    AcceptInvite {
        command_id: CommandId,
        invite_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_profile_id: Option<Uuid>,
    },
    GetInviteReceipt {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_host_id: Option<HostId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite_token: Option<String>,
        invite_id: Uuid,
        original_command_id: CommandId,
    },
    GetCatalog {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        workspaces_by_host: BTreeMap<HostId, WorkspaceId>,
        #[serde(default)]
        include_offline: bool,
    },
    ResolveCatalogEntry {
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_id: Option<Uuid>,
    },
    ListVaults {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        workspaces_by_host: BTreeMap<HostId, WorkspaceId>,
    },
    MoveSquadMember {
        command_id: CommandId,
        bot_id: BotId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_squad_id: Option<SquadId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_squad_id: Option<SquadId>,
    },
}

/// Typed RPC responses returned by `somad`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum SomadResponse {
    Hosts {
        hosts: Vec<HostDescriptor>,
    },
    Bots {
        bots: Vec<BotDescriptor>,
    },
    Bot {
        bot: BotDescriptor,
    },
    Workspaces {
        workspaces: Vec<WorkspaceRecord>,
    },
    Projects {
        projects: Vec<ProjectRecord>,
    },
    ProjectChat {
        project_id: ProjectId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        binding: Option<ProjectChatBinding>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<SessionRecord>,
    },
    Workflow {
        workflow: WorkflowDefinition,
    },
    TransitionPreview {
        preview: TransitionPreview,
    },
    Issue {
        issue: IssueRecord,
    },
    Comment {
        comment: IssueComment,
    },
    ProjectSynced {
        project_id: ProjectId,
        applied_events: u64,
        tracker_health: TrackerHealth,
    },
    CreateIntents {
        create_intents: Vec<ExternalCreateIntentSummary>,
    },
    CreateIntentResolved {
        intent_id: Uuid,
        state: ExternalCreateIntentState,
        #[serde(default)]
        issue_id: Option<IssueId>,
        #[serde(default)]
        successor_intent_id: Option<Uuid>,
    },
    Run {
        run: TaskRunRecord,
    },
    PeerHandoff {
        handoff: PeerHandoffRecord,
    },
    InboxItem {
        item: InboxItem,
    },
    Approval {
        approval: ApprovalRecord,
    },
    ChatAccepted {
        turn_id: TurnId,
        sequence: Sequence,
    },
    Sessions {
        sessions: Vec<SessionRecord>,
    },
    ThreadHistory {
        session: SessionRecord,
        turns: Vec<TurnRecord>,
    },
    Squads {
        squads: Vec<SquadRecord>,
    },
    Autopilots {
        autopilots: Vec<AutopilotRecord>,
    },
    PairingCode {
        code: String,
        expires_at: Timestamp,
    },
    Activity {
        entries: Vec<ActivityEntry>,
    },
    ActivityPruned {
        through_sequence: Sequence,
    },
    BotHarnessConfig {
        config: BotHarnessConfigView,
    },
    GatewayDocs {
        docs: Vec<GatewayDocSummary>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        evaluated_epochs: BTreeMap<HostId, u64>,
    },
    GatewayMounts {
        mount_ids: Vec<MountId>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        evaluated_epochs: BTreeMap<HostId, u64>,
    },
    InviteCreated {
        invite_id: Uuid,
        invite_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<Timestamp>,
        policy_generation: u64,
    },
    InviteRevoked {
        invite_id: Uuid,
        policy_generation: u64,
    },
    InviteAccepted {
        peer_host_id: HostId,
        peer_daemon_name: DaemonName,
        enrollment_id: Uuid,
        receipt_status: InviteReceiptStatus,
        receipt_grant_revision: u64,
        committed_at: Timestamp,
        current_grant_revision: u64,
        current_policy_generation: u64,
        status: InviteEnrollmentStatus,
        #[serde(default)]
        current_authorized_grants: Vec<AuthorizedGrantSummary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default_space_hint: Option<Uuid>,
    },
    Catalog {
        catalog_revision: u64,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        evaluated_epochs: BTreeMap<HostId, u64>,
        #[serde(default)]
        hosts: Vec<CatalogHostEntry>,
        #[serde(default)]
        workspaces: Vec<CatalogWorkspaceEntry>,
        #[serde(default)]
        spaces: Vec<CatalogSpaceEntry>,
        #[serde(default)]
        squads: Vec<CatalogSquadEntry>,
        #[serde(default)]
        bots: Vec<CatalogBotEntry>,
        #[serde(default)]
        vaults: Vec<VaultOwnershipDescriptor>,
    },
    CatalogEntry {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        evaluated_epochs: BTreeMap<HostId, u64>,
        bot: CatalogBotEntry,
    },
    Vaults {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        evaluated_epochs: BTreeMap<HostId, u64>,
        #[serde(default)]
        vaults: Vec<VaultOwnershipDescriptor>,
    },
    GatewayTermLookup {
        effective: Option<TermRecord>,
        shadowed: Vec<TermSummary>,
    },
    GatewayTerminologyList {
        items: Vec<TermSummary>,
        conflicts: Vec<TermConflictDiagnostic>,
        next_cursor: Option<String>,
    },
    GatewayTermUpserted {
        record: TermRecord,
        status: TermStatus,
    },
}

/// Authoritative snapshot payloads emitted by `somad` subscriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SomadSnapshot {
    Directory {
        hosts: Vec<HostDescriptor>,
        bots: Vec<BotDescriptor>,
    },
    Workspace {
        workspace: WorkspaceRecord,
        projects: Vec<ProjectRecord>,
    },
    Project {
        project: ProjectRecord,
        workflow: WorkflowDefinition,
        issues: Vec<IssueRecord>,
    },
    Issue {
        issue: IssueRecord,
        comments: Vec<IssueComment>,
        runs: Vec<TaskRunRecord>,
    },
    RunLog {
        run: TaskRunRecord,
        lines: Vec<RunLogLine>,
        evicted_through: u64,
    },
    Inbox {
        items: Vec<InboxItem>,
    },
    Approvals {
        approvals: Vec<ApprovalRecord>,
    },
    Thread {
        session: SessionRecord,
        #[serde(default)]
        turns: Vec<TurnRecord>,
    },
    Automation {
        squads: Vec<SquadRecord>,
        autopilots: Vec<AutopilotRecord>,
    },
    PeerHandoffs {
        handoffs: Vec<PeerHandoffRecord>,
    },
    Catalog {
        catalog_revision: u64,
        #[serde(default)]
        hosts: Vec<CatalogHostEntry>,
        #[serde(default)]
        workspaces: Vec<CatalogWorkspaceEntry>,
        #[serde(default)]
        spaces: Vec<CatalogSpaceEntry>,
        #[serde(default)]
        squads: Vec<CatalogSquadEntry>,
        #[serde(default)]
        bots: Vec<CatalogBotEntry>,
        #[serde(default)]
        vaults: Vec<VaultOwnershipDescriptor>,
    },
}

/// Durable sparse event payloads emitted by `somad` subscriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SomadEvent {
    HostUpdated {
        host: HostDescriptor,
    },
    BotUpdated {
        bot: BotDescriptor,
    },
    ProjectUpdated {
        project: ProjectRecord,
    },
    IssueUpdated {
        issue: IssueRecord,
    },
    CommentAdded {
        comment: IssueComment,
    },
    RunUpdated {
        run: TaskRunRecord,
    },
    RunLogAppended {
        line: RunLogLine,
    },
    InboxUpdated {
        item: InboxItem,
    },
    ApprovalUpdated {
        approval: ApprovalRecord,
    },
    PeerHandoffUpdated {
        handoff: PeerHandoffRecord,
    },
    TurnCommitted {
        thread_id: ThreadId,
        turn_id: TurnId,
        item_id: ItemId,
        origin: Origin,
        text: String,
    },
    SquadUpdated {
        squad: SquadRecord,
    },
    AutopilotUpdated {
        autopilot: AutopilotRecord,
    },
    PersonMentioned {
        person_id: PersonId,
        issue_id: IssueId,
        sequence: Sequence,
    },
    CatalogUpdated {
        host_id: HostId,
        policy_generation: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<Box<CatalogHostEntry>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bot: Option<Box<CatalogBotEntry>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        squad: Option<Box<CatalogSquadEntry>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault: Option<Box<VaultOwnershipDescriptor>>,
    },
    CatalogEntryRemoved {
        host_id: HostId,
        policy_generation: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bot_id: Option<BotId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        squad_id: Option<SquadId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<VaultId>,
    },
    TeamMoved {
        host_id: HostId,
        policy_generation: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bot: Option<CatalogBotEntry>,
        #[serde(default)]
        updated_squads: Vec<CatalogSquadEntry>,
        #[serde(default)]
        removed_squad_ids: Vec<HostQualifiedId>,
    },
}
