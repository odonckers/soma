//! Universal common tracker protocol contracts (`ADR-0010`).
//!
//! Shared by both compiled first-party providers in `crates/soma-trackers`
//! (`soma`, `github`, `gitlab`, `redmine`) and Stage 2 out-of-process stdio
//! plugins (`tracker-provider-frame.schema.json`), plus additive projection
//! types exposed over `ServiceKind::Somad` (`"external_trackers"`).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ErrorCode;
use crate::ids::{CommandId, IssueId, ProjectId, Timestamp};

/// Identifier for a tracker provider kind.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TrackerProviderKind {
    Soma,
    Github,
    Gitlab,
    Redmine,
    Plugin,
}

impl TrackerProviderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Soma => "soma",
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Redmine => "redmine",
            Self::Plugin => "plugin",
        }
    }
}

/// How workflow columns map onto upstream status representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StatusMode {
    #[default]
    NativeFields,
    NativeScopedLabels,
    EmulatedLabels,
    BinaryOnly,
}

/// Per-project outbound write consistency mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    #[default]
    WriteThrough,
    OfflineOutbox,
}

/// Synchronization state for projected external issues and comments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IssueSyncState {
    #[default]
    Native,
    Synced,
    PendingPush,
    Conflict,
}

/// Visibility of an issue comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommentVisibility {
    #[default]
    Public,
    Internal,
}

/// External reference metadata carried on projected `IssueRecord`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalIssueRef {
    pub provider: TrackerProviderKind,
    pub tracker_alias: String,
    pub external_id: String,
    pub display: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Explicit capability bitset negotiated by every tracker provider during `describe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(clippy::struct_excessive_bools)]
pub struct TrackerCapabilities {
    pub status_mode: StatusMode,
    pub native_threads: bool,
    pub scoped_labels: bool,
    pub custom_statuses: bool,
    pub sub_issues: bool,
    pub blocking_relations: bool,
    pub private_notes: bool,
    pub optimistic_lock: bool,
    pub webhooks: bool,
}

impl TrackerCapabilities {
    /// Capabilities for the zero-dependency built-in Soma WAL provider.
    pub const fn builtin() -> Self {
        Self {
            status_mode: StatusMode::NativeFields,
            native_threads: true,
            scoped_labels: true,
            custom_statuses: true,
            sub_issues: true,
            blocking_relations: true,
            private_notes: true,
            optimistic_lock: true,
            webhooks: false,
        }
    }
}

/// Non-secret project tracker binding summary exposed on `ProjectRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectTrackerSummary {
    pub tracker_alias: String,
    pub provider: TrackerProviderKind,
    pub display_target: String,
    pub write_mode: WriteMode,
    pub post_run_summary_comment: bool,
    pub status_mode: StatusMode,
    pub capabilities: TrackerCapabilities,
}

/// Health state of a tracker connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TrackerHealthState {
    #[default]
    Online,
    Syncing,
    RateLimited,
    AuthFailed,
    Offline,
}

/// Redacted tracker health snapshot exposed on `ProjectRecord` and `SyncProject`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrackerHealth {
    pub state: TrackerHealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_at: Option<Timestamp>,
    #[serde(default)]
    pub pending_outbox_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Lifecycle state of a durable two-phase `ExternalCreateIntent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExternalCreateIntentState {
    InFlight,
    UnknownOutcome,
    Committed,
    Rejected,
    Discarded,
}

/// Wire summary of an `ExternalCreateIntent` returned by `ListCreateIntents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalCreateIntentSummary {
    pub intent_id: Uuid,
    pub command_id: CommandId,
    pub principal_id: String,
    pub project_id: ProjectId,
    pub tracker_alias: String,
    pub correlation_marker: String,
    pub state: ExternalCreateIntentState,
    pub draft_title: String,
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_issue_id: Option<IssueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_intent_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Operator resolution for an `ExternalCreateIntent` in `unknown_outcome`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CreateIntentResolution {
    AttachExisting { external_id: String },
    ConfirmNotCreatedAndRetry,
    Discard,
}

/// Wire representation of `TrackerPerm` used in `OboProvenance`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TrackerPermWire {
    Read,
    Comment,
    Write,
    Admin,
}

/// Default polling cadence advertised by a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RateLimitPolicy {
    pub default_poll_active_secs: u64,
    pub default_poll_idle_secs: u64,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            default_poll_active_secs: 20,
            default_poll_idle_secs: 180,
        }
    }
}

/// Observed upstream rate-limit state returned with provider responses.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct RateLimitSnapshot {
    #[serde(default)]
    pub remaining: Option<u32>,
    #[serde(default)]
    pub reset_at: Option<String>,
}

/// Descriptor returned by `describe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProviderDescriptor {
    pub provider_kind: TrackerProviderKind,
    pub display_target: String,
    pub capabilities: TrackerCapabilities,
    pub rate_limit_policy: RateLimitPolicy,
}

/// Canonical upstream task state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NormalizedTaskState {
    Open,
    Closed,
}

/// Reason a task entered the `closed` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StateReason {
    Completed,
    NotPlanned,
    Duplicate,
}

/// Author identity returned by an external tracker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalAuthor {
    pub external_user_id: String,
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub is_bot: bool,
}

/// Field changed in a [`NormalizedChangeEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NormalizedChangeField {
    Created,
    Title,
    Body,
    Status,
    Labels,
    Assignees,
    Other,
}

/// Per-field attributed upstream change event for independent taint/authz evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedChangeEvent {
    pub change_id: String,
    pub field: NormalizedChangeField,
    #[serde(default)]
    pub author: Option<ExternalAuthor>,
    pub changed_at: String,
    #[serde(default)]
    pub from_value: Option<String>,
    #[serde(default)]
    pub to_value: Option<String>,
}

/// Normalized task returned by `pull_delta`, `get_task`, and mutation receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedTask {
    pub external_id: String,
    pub display: String,
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    pub state: NormalizedTaskState,
    pub status_key: String,
    #[serde(default)]
    pub labels: Vec<String>,
    pub author: ExternalAuthor,
    #[serde(default)]
    pub assignee_ids: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub moved_to_external_id: Option<String>,
    #[serde(default)]
    pub status_conflict: Option<Vec<String>>,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub correlation_marker: Option<String>,
    #[serde(default)]
    pub changes: Vec<NormalizedChangeEvent>,
    pub updated_at: String,
    pub upstream_version: String,
}

/// Normalized comment/note/journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedComment {
    pub external_comment_id: String,
    pub task_external_id: String,
    #[serde(default)]
    pub parent_external_comment_id: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    pub body: String,
    pub visibility: CommentVisibility,
    pub author: ExternalAuthor,
    pub created_at: String,
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// Kind of directed relation between upstream tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NormalizedRelationKind {
    Parent,
    Blocks,
    BlockedBy,
}

/// Directed edge between upstream task IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedRelation {
    pub source_external_id: String,
    pub target_external_id: String,
    pub kind: NormalizedRelationKind,
    #[serde(default)]
    pub note: Option<String>,
}

/// Target status for `create_task` and `transition_task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedStatusTarget {
    pub state: NormalizedTaskState,
    pub status_key: String,
    #[serde(default)]
    pub state_reason: Option<StateReason>,
    #[serde(default)]
    pub remove_status_labels: Vec<String>,
}

/// On-behalf-of audit provenance forwarded on outbound tracker mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OboProvenance {
    pub actor_principal_id: Uuid,
    #[serde(default)]
    pub delegators: Vec<Uuid>,
    #[serde(default)]
    pub on_behalf_of_external_user_id: Option<String>,
    #[serde(default)]
    pub effective_perms: Vec<TrackerPermWire>,
}

/// Outbound draft payload for `create_task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedTaskDraft {
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    pub status: NormalizedStatusTarget,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub assignee_ids: Vec<String>,
    #[serde(default)]
    pub priority: Option<String>,
}

/// Sparse outbound patch for `update_task`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedTaskPatch {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub add_labels: Vec<String>,
    #[serde(default)]
    pub remove_labels: Vec<String>,
    #[serde(default)]
    pub assignee_ids: Option<Vec<String>>,
    #[serde(default)]
    pub priority: Option<String>,
}

/// Result of `pull_delta`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct SyncDeltaPage {
    pub not_modified: bool,
    #[serde(default)]
    pub tasks: Vec<NormalizedTask>,
    #[serde(default)]
    pub comments: Vec<NormalizedComment>,
    #[serde(default)]
    pub relations: Vec<NormalizedRelation>,
    #[serde(default)]
    pub tombstones: Vec<String>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub rate_limit: RateLimitSnapshot,
}

/// Result of `get_task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskFetchResult {
    pub not_modified: bool,
    #[serde(default)]
    pub task: Option<NormalizedTask>,
    #[serde(default)]
    pub rate_limit: RateLimitSnapshot,
}

/// Receipt returned by `create_task`, `update_task`, and `transition_task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MutationReceipt {
    pub task: NormalizedTask,
    pub upstream_version: String,
    #[serde(default)]
    pub rate_limit: RateLimitSnapshot,
}

/// Receipt returned by `add_comment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CommentReceipt {
    pub comment: NormalizedComment,
    #[serde(default)]
    pub rate_limit: RateLimitSnapshot,
}

/// Receipt returned by `set_relations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RelationReceipt {
    #[serde(default)]
    pub relations: Vec<NormalizedRelation>,
    #[serde(default)]
    pub rate_limit: RateLimitSnapshot,
}

/// Result of `verify_webhook` (wakeup hints only; never state truth).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WebhookPoke {
    pub verified: bool,
    #[serde(default)]
    pub dirty_external_ids: Vec<String>,
}

/// Credential payload passed once inside the `describe` stdin frame for Stage 2 plugins.
///
/// Custom `Debug` masks `secret` as `"[REDACTED]"`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrackerAuthPayload {
    pub kind: String,
    pub secret: String,
}

impl std::fmt::Debug for TrackerAuthPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackerAuthPayload")
            .field("kind", &self.kind)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Error payload carried on `tracker_response` when `ok == false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrackerProviderError {
    pub code: ErrorCode,
    #[serde(default)]
    pub retry_after_ms: Option<u64>,
    #[serde(default)]
    pub upstream_version: Option<String>,
    pub message: String,
}

/// Request operations spoken by `TrackerProvider` and Stage 2 stdio plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TrackerProviderRequest {
    Describe {
        protocol_version: String,
        tracker_alias: String,
        config: BTreeMap<String, serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<TrackerAuthPayload>,
    },
    PullDelta {
        #[serde(default)]
        cursor: Option<String>,
        #[serde(default)]
        if_none_match: Option<String>,
        limit: u32,
    },
    GetTask {
        external_id: String,
        #[serde(default)]
        if_none_match: Option<String>,
    },
    CreateTask {
        idempotency_key: Uuid,
        correlation_marker: String,
        draft: NormalizedTaskDraft,
        obo: OboProvenance,
    },
    UpdateTask {
        idempotency_key: Uuid,
        external_id: String,
        #[serde(default)]
        expected_version: Option<String>,
        patch: NormalizedTaskPatch,
        obo: OboProvenance,
    },
    TransitionTask {
        idempotency_key: Uuid,
        external_id: String,
        #[serde(default)]
        expected_version: Option<String>,
        target_status: NormalizedStatusTarget,
        obo: OboProvenance,
    },
    AddComment {
        idempotency_key: Uuid,
        external_id: String,
        #[serde(default)]
        parent_external_comment_id: Option<String>,
        body: String,
        visibility: CommentVisibility,
        obo: OboProvenance,
    },
    SetRelations {
        idempotency_key: Uuid,
        external_id: String,
        #[serde(default)]
        parent_external_id: Option<String>,
        #[serde(default)]
        blocked_by_external_ids: Vec<String>,
    },
    VerifyWebhook {
        #[serde(default)]
        headers: BTreeMap<String, String>,
        body_sha256: String,
        raw_body: String,
    },
}

/// Top-level response payload for `tracker_response`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum TrackerProviderResult {
    Describe(ProviderDescriptor),
    PullDelta(SyncDeltaPage),
    GetTask(TaskFetchResult),
    Mutation(MutationReceipt),
    Comment(CommentReceipt),
    Relation(RelationReceipt),
    Webhook(WebhookPoke),
}

/// Top-level frame exchanged over `tracker-provider-frame` stdio pipes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "frame", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum TrackerProviderFrame {
    TrackerRequest {
        id: u64,
        #[serde(flatten)]
        request: TrackerProviderRequest,
    },
    TrackerResponse {
        id: u64,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<TrackerProviderResult>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<TrackerProviderError>,
    },
}

/// Extracts `<!-- soma-intent:<uuid> -->` from a Markdown body, if present.
pub fn extract_intent_marker(body: &str) -> Option<String> {
    const PREFIX: &str = "<!-- soma-intent:";
    const SUFFIX: &str = " -->";
    let start = body.find(PREFIX)?;
    let rest = &body[start + PREFIX.len()..];
    let end = rest.find(SUFFIX)?;
    let candidate = rest[..end].trim();
    if candidate.is_empty() {
        None
    } else {
        Some(candidate.to_owned())
    }
}

/// Appends `<!-- soma-intent:<marker> -->` to a Markdown body unless already present.
pub fn embed_intent_marker(body: Option<&str>, marker: &str) -> String {
    let tag = format!("<!-- soma-intent:{marker} -->");
    match body {
        Some(existing) if existing.contains(&tag) => existing.to_owned(),
        Some(existing) if !existing.trim().is_empty() => format!("{existing}\n\n{tag}"),
        _ => tag,
    }
}

/// Extracts `<!-- soma-parent: <ext_id> -->` from a flat-comment Markdown body, if present.
pub fn extract_parent_comment_marker(body: &str) -> Option<String> {
    const PREFIX: &str = "<!-- soma-parent:";
    const SUFFIX: &str = "-->";
    let start = body.find(PREFIX)?;
    let rest = &body[start + PREFIX.len()..];
    let end = rest.find(SUFFIX)?;
    let candidate = rest[..end].trim();
    if candidate.is_empty() {
        None
    } else {
        Some(candidate.to_owned())
    }
}

/// Formats a flattened reply body with a concise quote and `<!-- soma-parent: <ext_id> -->`.
pub fn format_flat_reply(
    parent_external_id: &str,
    parent_excerpt: Option<&str>,
    body: &str,
) -> String {
    let marker = format!("<!-- soma-parent: {parent_external_id} -->");
    if let Some(excerpt) = parent_excerpt {
        let first_line = excerpt.lines().next().unwrap_or("").trim();
        if !first_line.is_empty() {
            let truncated: String = first_line.chars().take(120).collect();
            return format!("> {truncated}\n\n{body}\n\n{marker}");
        }
    }
    format!("{body}\n\n{marker}")
}

/// Validates an external tracker URL scheme against the tracker's configured `base_url`.
///
/// Always permits `https://`. Permits `http://` **only** when `allow_http_base_url` is true
/// (the admin explicitly configured an `http://` `base_url` for this tracker). Rejects
/// `javascript:`, `data:`, `file:`, and all other schemes.
pub fn validate_external_url(raw: &str, allow_http_base_url: bool) -> Option<String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || (allow_http_base_url && lower.starts_with("http://")) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}
