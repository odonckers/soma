//! Durable single-writer event-sourced store with append-only WAL, torn-tail recovery,
//! atomic snapshot checkpoints, `CommandId` idempotency, and full Synapse projections.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use synapse::error::ErrorCode;
use synapse::ids::{
    ApprovalId, AutopilotId, BotId, CommandId, DaemonName, HostId, IssueId, IssueKey, ItemId,
    LogId, PersonId, ProjectId, QualifiedAddress, RunId, Sequence, SessionId, SquadId, ThreadId,
    TurnId, WorkspaceId,
};
use synapse::somad::{
    ActivityEntry, ApprovalDecision, ApprovalRecord, ApprovalState, AutopilotRecord, BotDescriptor,
    ExecutionMode, HandoffDirection, HandoffStatus, HostDescriptor, InboxItem, InboxMutation,
    IssueComment, IssuePriority, IssueRecord, PeerHandoffRecord, ProjectRecord, ProjectResource,
    ReplyAction, RunLogLine, RunState, SavedView, SessionKind, SessionRecord, SomadEvent,
    SomadResponse, SomadSnapshot, SomadSubscriptionTarget, SquadRecord, TaskRunRecord,
    TransitionPreview, TurnRecord, WorkflowColumn, WorkflowDefinition, WorkspaceRecord,
};
use synapse::visibility::{Origin, Principal, PrincipalSubject};
use uuid::Uuid;

use crate::config::{DeploymentMode, SomadConfig};
use crate::fs_util::{
    now_timestamp, open_private_append, read_json_optional, sha256_hex, sync_dir, write_json_atomic,
};

/// Maximum retained log lines per run before head eviction advances `evicted_through`.
pub const MAX_RUN_LOG_LINES: usize = 1024;

/// Default compaction threshold (number of WAL records appended since last snapshot).
pub const DEFAULT_COMPACT_AFTER: u64 = 500;

/// Single WAL record envelope with per-line SHA-256 integrity.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WalLine {
    sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    end_sequence: Option<u64>,
    event: StoredEvent,
    sha256: String,
}

/// Raw WAL envelope used to verify the SHA-256 over the exact on-disk `event` JSON bytes
/// before typed deserialization, preserving checksum validity across additive `#[serde(default)]`
/// field upgrades.
#[derive(Deserialize)]
struct RawWalLine<'a> {
    sequence: u64,
    #[serde(default)]
    end_sequence: Option<u64>,
    #[serde(borrow)]
    event: &'a serde_json::value::RawValue,
    sha256: String,
}

fn verify_and_parse_wal_line(s: &str) -> Option<(u64, Option<u64>, StoredEvent, bool)> {
    let raw = serde_json::from_str::<RawWalLine<'_>>(s).ok()?;
    let raw_match = sha256_hex(raw.event.get().as_bytes()) == raw.sha256;
    let event = serde_json::from_str::<StoredEvent>(raw.event.get()).ok()?;
    let checksum_ok = if raw_match {
        true
    } else {
        serde_json::to_vec(&event).is_ok_and(|payload| sha256_hex(&payload) == raw.sha256)
    };
    Some((raw.sequence, raw.end_sequence, event, checksum_ok))
}

/// Internal durable event union persisted in the WAL.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StoredEvent {
    WorkspaceUpserted(WorkspaceRecord),
    ProjectUpserted(ProjectRecord),
    WorkflowUpserted(WorkflowDefinition),
    SquadUpserted(SquadRecord),
    SquadMoved {
        squads: Vec<SquadRecord>,
    },
    AutopilotUpserted(AutopilotRecord),
    SessionCreated(SessionRecord),
    SessionUpdated(SessionRecord),
    RoomTurnCancelled {
        thread_id: ThreadId,
        turn_id: TurnId,
        reason: synapse::somad::RoomTurnCancelReason,
    },
    RoomTurnQueueUpdated {
        thread_id: ThreadId,
        queue: Vec<synapse::somad::QueuedRoomTurnView>,
    },
    ProjectChatSessionCreated {
        session: SessionRecord,
        owner_principal: Uuid,
    },
    IssueCreated(IssueRecord),
    IssueUpdated(IssueRecord),
    CommentAdded(IssueComment),
    RunUpdated(TaskRunRecord),
    RunLogAppended(RunLogLine),
    PeerHandoffUpdated(PeerHandoffRecord),
    InboxUpdated {
        principal: Uuid,
        item: InboxItem,
    },
    ApprovalUpdated(ApprovalRecord),
    TurnCommitted {
        turn: TurnRecord,
        peer_tainted: bool,
    },
    ActivityAdded(ActivityEntry),
    ActivityPruned {
        through_sequence: Sequence,
    },
    CommandRecorded {
        principal: Uuid,
        command_id: Uuid,
        request_digest: String,
        response: SomadResponse,
    },
    /// Atomic batch persisted as a single WAL line and single `fsync`.
    Batch(Vec<StoredEvent>),
    ApprovalMetaRecorded {
        approval_id: ApprovalId,
        meta: ApprovalMeta,
    },
    /// Records the durable `external_session_id` + audience binding for a `(scope, bot)` pair.
    HarnessSessionBound {
        key: String,
        binding: crate::harness::HarnessSessionBinding,
    },
    IssueHopRecorded {
        issue_id: IssueId,
        hops: u8,
        ancestors: Vec<Uuid>,
    },
    HandoffDeliveryReserved {
        handoff_id: ItemId,
        send_command_id: Uuid,
    },
    PeerReceiptRecorded {
        dedup_id: Uuid,
        enrollment_id: Uuid,
        grant_revision: u64,
        receipt_hash: String,
    },
    PeerTurnsCancelled {
        enrollment_id: Uuid,
    },
    /// Durable external tracker ID alias (`"<tracker_uuid>:<external_id>" -> canonical IssueId`).
    ExternalAliasRecorded {
        alias_key: String,
        canonical_issue_id: IssueId,
    },
    /// Durable external comment-to-thread mapping (e.g. GitLab `note_id -> discussion_id`).
    ExternalCommentThreadRecorded {
        tracker_alias: String,
        external_comment_id: String,
        thread_id: String,
    },
    /// Tracks whether an issue's `parent_id` originated from an upstream tracker sync.
    UpstreamParentSet {
        child_issue_id: IssueId,
        from_upstream: bool,
    },
    /// Tracks whether a `(blocked_issue_id, blocker_issue_id)` edge originated from upstream sync.
    UpstreamBlockerSet {
        blocked_issue_id: IssueId,
        blocker_issue_id: IssueId,
        from_upstream: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_issue_id: Option<IssueId>,
    },
    /// Tracks an in-flight/uncertain outbox comment delivery attempt so retries never repost blindly.
    CommentFlushAttempted {
        comment_id: ItemId,
        in_flight: bool,
    },
    /// Tracks an in-flight/uncertain initial `AddComment` POST keyed by `(principal, command_id)`.
    CommentCommandAttempted {
        principal: Uuid,
        command_id: Uuid,
        in_flight: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_digest: Option<String>,
    },
    /// Atomic alias merge reparenting a provisional destination issue onto the canonical source issue.
    ExternalAliasMerged {
        provisional_issue_id: IssueId,
        canonical_issue_id: IssueId,
        alias_key: String,
    },
    /// Durable two-phase `ExternalCreateIntent` record (`ADR-0010`).
    CreateIntentUpserted(crate::tracker_sync::ExternalCreateIntentRecord),
    /// Last synced upstream version (`ETag` / `updated_at` / `lock_version`) for an issue.
    IssueUpstreamVersionRecorded {
        issue_id: IssueId,
        upstream_version: String,
    },
    /// Durable `RoutingReceipt` for Team Lead `InternalRoutingThread` (`OOS-49`).
    RoutingReceiptUpserted {
        receipt: synapse::somad::RoutingReceipt,
        routing_revision: u64,
        #[serde(default)]
        source_text: Option<String>,
    },
    /// Durable binding between a specific `(receipt_id, routing_revision)` and the exact
    /// execution attempt (`run_id`) created while triaging that receipt (`ADR-0014`).
    RoutingReceiptAttemptBound {
        receipt_id: Uuid,
        routing_revision: u64,
        internal_thread_id: ThreadId,
        run_id: RunId,
    },
    /// Durable `SquadIntakeItem` for Team Lead / Team Folder intake queues (`PS-17`).
    SquadIntakeUpserted(synapse::somad::SquadIntakeItem),
    /// Worker concurrency limit config revision bump (advances ONLY on limit changes, `PS-11`).
    BotCapacityRevisionSet {
        bot_id: BotId,
        capacity_revision: u64,
    },
    /// Worker slot queue update (`waiting`, `in_progress`, `up_next`).
    BotSlotQueueUpdated {
        bot_id: BotId,
        waiting: Vec<IssueId>,
        in_progress: Vec<IssueId>,
        up_next: Vec<IssueId>,
    },
    /// Bot `soul.md` revisioned update (`update_bot_config`).
    SoulDocumentUpdated {
        bot_id: BotId,
        markdown: String,
        revision: u64,
    },
    /// Durable pending audit record committed atomically with a command.
    PendingAuditRecorded(PendingAudit),
    /// Marks a durable pending audit record as delivered to the audit ledger.
    PendingAuditFlushed {
        key: String,
    },
}

/// Durable audit record queued in the WAL until flushed to the audit ledger.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingAudit {
    pub key: String,
    pub policy_generation: u64,
    pub actor: Uuid,
    pub delegator_chain: Vec<Uuid>,
    pub action: String,
    pub target: String,
    pub admitted: bool,
    pub reason: String,
}

/// Cached idempotent command entry keyed by `(principal, command_id)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRecord {
    pub request_digest: String,
    pub response: SomadResponse,
}

/// Per-run dense log ring buffer with eviction watermark.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunLogBuffer {
    pub evicted_through: u64,
    pub latest_run_seq: u64,
    pub lines: VecDeque<RunLogLine>,
}

impl RunLogBuffer {
    pub fn append(&mut self, mut line: RunLogLine) -> RunLogLine {
        self.latest_run_seq += 1;
        line.run_seq = self.latest_run_seq;
        self.lines.push_back(line.clone());
        while self.lines.len() > MAX_RUN_LOG_LINES {
            if let Some(evicted) = self.lines.pop_front() {
                self.evicted_through = self.evicted_through.max(evicted.run_seq);
            }
        }
        line
    }
}

/// Materialized projection state persisted in `snapshot.json` and rebuilt from WAL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreState {
    pub log_id: LogId,
    pub high_water: u64,
    pub workspaces: BTreeMap<WorkspaceId, WorkspaceRecord>,
    pub projects: BTreeMap<ProjectId, ProjectRecord>,
    pub workflows: BTreeMap<ProjectId, WorkflowDefinition>,
    pub issue_counters: BTreeMap<ProjectId, u64>,
    pub issues: BTreeMap<IssueId, IssueRecord>,
    pub comments: BTreeMap<IssueId, Vec<IssueComment>>,
    pub runs: BTreeMap<RunId, TaskRunRecord>,
    #[serde(default)]
    pub run_order: Vec<RunId>,
    pub run_logs: BTreeMap<RunId, RunLogBuffer>,
    pub peer_handoffs: BTreeMap<ItemId, PeerHandoffRecord>,
    pub inbox: BTreeMap<Uuid, BTreeMap<IssueId, InboxItem>>,
    pub approvals: BTreeMap<ApprovalId, ApprovalRecord>,
    pub approval_meta: BTreeMap<ApprovalId, ApprovalMeta>,
    pub sessions: BTreeMap<ThreadId, SessionRecord>,
    #[serde(default)]
    pub session_owners: BTreeMap<ThreadId, Uuid>,
    pub turns: BTreeMap<ThreadId, Vec<TurnRecord>>,
    pub squads: BTreeMap<SquadId, SquadRecord>,
    pub autopilots: BTreeMap<AutopilotId, AutopilotRecord>,
    pub activity: Vec<ActivityEntry>,
    pub activity_pruned_through: u64,
    pub commands: BTreeMap<String, CommandRecord>,
    pub peer_receipts: BTreeMap<Uuid, PeerReceipt>,
    #[serde(default)]
    pub issue_hops: BTreeMap<String, u8>,
    #[serde(default)]
    pub issue_ancestors: BTreeMap<String, Vec<Uuid>>,
    #[serde(default)]
    pub handoff_deliveries: BTreeMap<ItemId, Uuid>,
    #[serde(default)]
    pub harness_sessions: BTreeMap<String, crate::harness::HarnessSessionBinding>,
    /// Durable external tracker ID aliases (`"<tracker_uuid>:<external_id>" -> canonical IssueId`).
    #[serde(default)]
    pub external_aliases: BTreeMap<String, IssueId>,
    /// Durable external comment-to-thread mappings (`"<tracker_alias>:<external_comment_id>" -> thread_id`).
    #[serde(default)]
    pub external_comment_threads: BTreeMap<String, String>,
    /// Child issues whose `parent_id` was imported from an external tracker.
    #[serde(default)]
    pub upstream_parent_ids: BTreeSet<IssueId>,
    /// Upstream-originated `blocked_by` edges (`blocked -> set of blockers`).
    #[serde(default)]
    pub upstream_blocked_by: BTreeMap<IssueId, BTreeSet<IssueId>>,
    /// Reporting/owning issue for each upstream `blocked_by` edge (`"<blocked>:<blocker>" -> owner`).
    #[serde(default)]
    pub upstream_blocker_owners: BTreeMap<String, IssueId>,
    /// Comments with an in-flight or uncertain upstream delivery attempt (do not blindly repost).
    #[serde(default)]
    pub in_flight_comment_flushes: BTreeSet<ItemId>,
    /// Initial `AddComment` commands whose upstream POST outcome is in-flight or uncertain, mapped to `request_digest`.
    #[serde(default)]
    pub in_flight_comment_commands: BTreeMap<String, String>,
    /// Forwarding tombstones after order-independent move merge (`provisional -> canonical`).
    #[serde(default)]
    pub issue_redirects: BTreeMap<IssueId, IssueId>,
    /// Last synced upstream version per issue (`ETag` / `updated_at` / `lock_version`).
    #[serde(default)]
    pub issue_upstream_versions: BTreeMap<IssueId, String>,
    /// Durable two-phase `ExternalCreateIntent` records keyed by `intent_id`.
    #[serde(default)]
    pub create_intents: BTreeMap<Uuid, crate::tracker_sync::ExternalCreateIntentRecord>,
    /// Index of `(principal, command_id)` -> `intent_id` preventing duplicate create posts.
    #[serde(default)]
    pub create_intent_commands: BTreeMap<String, Uuid>,
    #[serde(default)]
    pub routing_receipts: BTreeMap<Uuid, synapse::somad::RoutingReceipt>,
    pub routing_receipt_runs: BTreeMap<(Uuid, u64), (ThreadId, RunId)>,
    #[serde(default)]
    pub routing_source_texts: BTreeMap<Uuid, String>,
    #[serde(default)]
    pub routing_revisions: BTreeMap<String, u64>,
    #[serde(default)]
    pub squad_intake_items: Vec<synapse::somad::SquadIntakeItem>,
    #[serde(default)]
    pub bot_capacity_revisions: BTreeMap<String, u64>,
    #[serde(default)]
    pub bot_waiting_queue: BTreeMap<String, Vec<IssueId>>,
    #[serde(default)]
    pub bot_in_progress_queue: BTreeMap<String, Vec<IssueId>>,
    #[serde(default)]
    pub bot_up_next_queue: BTreeMap<String, Vec<IssueId>>,
    #[serde(default)]
    pub soul_documents: BTreeMap<String, (String, u64)>,
    #[serde(default)]
    pub pending_audits: BTreeMap<String, PendingAudit>,
}

/// Formats a JSON-serializable map key for `(principal, command_id)`.
pub fn command_map_key(principal: Uuid, command_id: Uuid) -> String {
    format!("{principal}:{command_id}")
}

/// Deferred run work attached to an `ask_before` approval hold so approving releases it once.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeldRun {
    pub issue_id: IssueId,
    pub bot_id: BotId,
    pub principal: Uuid,
    pub command_id: CommandId,
    pub request_digest: String,
}

/// Metadata attached to an approval for payload-binding and single-flight enforcement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalMeta {
    pub target_bot_slug: String,
    pub payload_sha256: String,
    pub policy_generation: u64,
    pub required_approver_circles: Vec<String>,
    #[serde(default)]
    pub held_run: Option<HeldRun>,
    #[serde(default)]
    pub approved_by: Option<Uuid>,
    #[serde(default)]
    pub approved_at: Option<synapse::ids::Timestamp>,
    #[serde(default)]
    pub thread_id: Option<ThreadId>,
    #[serde(default)]
    pub bound_roster_revision: Option<u64>,
    #[serde(default)]
    pub initiator_principal_id: Option<Uuid>,
    #[serde(default)]
    pub require_distinct_approver: bool,
}

/// Atomic cross-server deduplication receipt keyed by `UUIDv5(sender_host_id, sender_command_id)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerReceipt {
    pub enrollment_id: Uuid,
    pub grant_revision: u64,
    pub receipt_hash: String,
}

impl StoreState {
    fn empty() -> Self {
        Self {
            log_id: LogId::new_v4(),
            high_water: 0,
            workspaces: BTreeMap::new(),
            projects: BTreeMap::new(),
            workflows: BTreeMap::new(),
            issue_counters: BTreeMap::new(),
            issues: BTreeMap::new(),
            comments: BTreeMap::new(),
            runs: BTreeMap::new(),
            run_order: Vec::new(),
            run_logs: BTreeMap::new(),
            peer_handoffs: BTreeMap::new(),
            inbox: BTreeMap::new(),
            approvals: BTreeMap::new(),
            approval_meta: BTreeMap::new(),
            sessions: BTreeMap::new(),
            session_owners: BTreeMap::new(),
            turns: BTreeMap::new(),
            squads: BTreeMap::new(),
            autopilots: BTreeMap::new(),
            activity: Vec::new(),
            activity_pruned_through: 0,
            commands: BTreeMap::new(),
            peer_receipts: BTreeMap::new(),
            issue_hops: BTreeMap::new(),
            issue_ancestors: BTreeMap::new(),
            handoff_deliveries: BTreeMap::new(),
            harness_sessions: BTreeMap::new(),
            external_aliases: BTreeMap::new(),
            external_comment_threads: BTreeMap::new(),
            upstream_parent_ids: BTreeSet::new(),
            upstream_blocked_by: BTreeMap::new(),
            upstream_blocker_owners: BTreeMap::new(),
            in_flight_comment_flushes: BTreeSet::new(),
            in_flight_comment_commands: BTreeMap::new(),
            issue_redirects: BTreeMap::new(),
            issue_upstream_versions: BTreeMap::new(),
            create_intents: BTreeMap::new(),
            create_intent_commands: BTreeMap::new(),
            routing_receipts: BTreeMap::new(),
            routing_receipt_runs: BTreeMap::new(),
            routing_source_texts: BTreeMap::new(),
            routing_revisions: BTreeMap::new(),
            squad_intake_items: Vec::new(),
            bot_capacity_revisions: BTreeMap::new(),
            bot_waiting_queue: BTreeMap::new(),
            bot_in_progress_queue: BTreeMap::new(),
            bot_up_next_queue: BTreeMap::new(),
            soul_documents: BTreeMap::new(),
            pending_audits: BTreeMap::new(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply(&mut self, seq: u64, event: StoredEvent) {
        self.high_water = self.high_water.max(seq);
        match event {
            StoredEvent::WorkspaceUpserted(ws) => {
                self.workspaces.insert(ws.workspace_id, ws);
            }
            StoredEvent::ProjectUpserted(proj) => {
                self.projects.insert(proj.project_id, proj);
            }
            StoredEvent::WorkflowUpserted(wf) => {
                self.workflows.insert(wf.project_id, wf);
            }
            StoredEvent::SquadUpserted(squad) => {
                self.squads.insert(squad.squad_id, squad);
            }
            StoredEvent::SquadMoved { squads } => {
                for squad in squads {
                    self.squads.insert(squad.squad_id, squad);
                }
            }
            StoredEvent::AutopilotUpserted(auto) => {
                self.autopilots.insert(auto.autopilot_id, auto);
            }
            StoredEvent::SessionCreated(sess) => {
                self.sessions.entry(sess.thread_id).or_insert(sess);
            }
            StoredEvent::SessionUpdated(sess) => {
                self.sessions.insert(sess.thread_id, sess);
            }
            StoredEvent::RoomTurnCancelled { .. } | StoredEvent::RoomTurnQueueUpdated { .. } => {}
            StoredEvent::ProjectChatSessionCreated {
                session,
                owner_principal,
            } => {
                self.session_owners
                    .insert(session.thread_id, owner_principal);
                self.sessions.entry(session.thread_id).or_insert(session);
            }
            StoredEvent::IssueCreated(issue) => {
                let counter = self.issue_counters.entry(issue.project_id).or_insert(0);
                *counter += 1;
                self.issues.insert(issue.issue_id, issue);
            }
            StoredEvent::IssueUpdated(issue) => {
                self.issues.insert(issue.issue_id, issue);
            }
            StoredEvent::CommentAdded(comment) => {
                let list = self.comments.entry(comment.issue_id).or_default();
                if let Some(existing) = list.iter_mut().find(|c| c.comment_id == comment.comment_id)
                {
                    *existing = comment;
                } else {
                    list.push(comment);
                }
            }
            StoredEvent::HarnessSessionBound { key, binding } => {
                self.harness_sessions.insert(key, binding);
            }
            StoredEvent::RunUpdated(run) => {
                if !self.runs.contains_key(&run.run_id) {
                    self.run_order.push(run.run_id);
                }
                self.runs.insert(run.run_id, run);
            }
            StoredEvent::RunLogAppended(line) => {
                let run_id = line.run_id;
                let buf = self.run_logs.entry(run_id).or_default();
                let stored = buf.append(line);
                if let Some(run) = self.runs.get_mut(&run_id) {
                    run.latest_run_seq = stored.run_seq;
                }
            }
            StoredEvent::PeerHandoffUpdated(h) => {
                self.peer_handoffs.insert(h.handoff_id, h);
            }
            StoredEvent::InboxUpdated { principal, item } => {
                self.inbox
                    .entry(principal)
                    .or_default()
                    .insert(item.issue_id, item);
            }
            StoredEvent::ApprovalUpdated(appr) => {
                self.approvals.insert(appr.approval_id, appr);
            }
            StoredEvent::TurnCommitted { turn, peer_tainted } => {
                if let Some(sess) = self.sessions.get_mut(&turn.thread_id) {
                    sess.latest_sequence = turn.sequence;
                    sess.peer_tainted |= peer_tainted;
                }
                self.turns.entry(turn.thread_id).or_default().push(turn);
            }
            StoredEvent::ActivityAdded(entry) => {
                self.activity.push(entry);
            }
            StoredEvent::ActivityPruned { through_sequence } => {
                self.activity_pruned_through = self.activity_pruned_through.max(through_sequence.0);
                self.activity.retain(|e| e.sequence.0 > through_sequence.0);
            }
            StoredEvent::CommandRecorded {
                principal,
                command_id,
                request_digest,
                response,
            } => {
                self.commands
                    .entry(command_map_key(principal, command_id))
                    .or_insert(CommandRecord {
                        request_digest,
                        response,
                    });
            }
            StoredEvent::Batch(events) => {
                for inner in events {
                    self.apply(seq, inner);
                }
            }
            StoredEvent::ApprovalMetaRecorded { approval_id, meta } => {
                self.approval_meta.insert(approval_id, meta);
            }
            StoredEvent::IssueHopRecorded {
                issue_id,
                hops,
                ancestors,
            } => {
                let key = issue_id.to_string();
                self.issue_hops.insert(key.clone(), hops);
                self.issue_ancestors.insert(key, ancestors);
            }
            StoredEvent::HandoffDeliveryReserved {
                handoff_id,
                send_command_id,
            } => {
                self.handoff_deliveries
                    .entry(handoff_id)
                    .or_insert(send_command_id);
            }
            StoredEvent::PeerReceiptRecorded {
                dedup_id,
                enrollment_id,
                grant_revision,
                receipt_hash,
            } => {
                self.peer_receipts.insert(
                    dedup_id,
                    PeerReceipt {
                        enrollment_id,
                        grant_revision,
                        receipt_hash,
                    },
                );
            }
            StoredEvent::PeerTurnsCancelled { enrollment_id } => {
                for handoff in self.peer_handoffs.values_mut() {
                    if handoff.status == HandoffStatus::PendingReview {
                        handoff.status = HandoffStatus::Revoked;
                    }
                }
                let _ = enrollment_id;
            }
            StoredEvent::ExternalAliasRecorded {
                alias_key,
                canonical_issue_id,
            } => {
                self.external_aliases.insert(alias_key, canonical_issue_id);
            }
            StoredEvent::ExternalCommentThreadRecorded {
                tracker_alias,
                external_comment_id,
                thread_id,
            } => {
                self.external_comment_threads
                    .insert(format!("{tracker_alias}:{external_comment_id}"), thread_id);
            }
            StoredEvent::UpstreamParentSet {
                child_issue_id,
                from_upstream,
            } => {
                if from_upstream {
                    self.upstream_parent_ids.insert(child_issue_id);
                } else {
                    self.upstream_parent_ids.remove(&child_issue_id);
                }
            }
            StoredEvent::UpstreamBlockerSet {
                blocked_issue_id,
                blocker_issue_id,
                from_upstream,
                owner_issue_id,
            } => {
                let owner_key = format!("{blocked_issue_id}:{blocker_issue_id}");
                if from_upstream {
                    self.upstream_blocked_by
                        .entry(blocked_issue_id)
                        .or_default()
                        .insert(blocker_issue_id);
                    if let Some(owner) = owner_issue_id {
                        self.upstream_blocker_owners.insert(owner_key, owner);
                    }
                } else {
                    self.upstream_blocker_owners.remove(&owner_key);
                    if let Some(set) = self.upstream_blocked_by.get_mut(&blocked_issue_id) {
                        set.remove(&blocker_issue_id);
                        if set.is_empty() {
                            self.upstream_blocked_by.remove(&blocked_issue_id);
                        }
                    }
                }
            }
            StoredEvent::CommentFlushAttempted {
                comment_id,
                in_flight,
            } => {
                if in_flight {
                    self.in_flight_comment_flushes.insert(comment_id);
                } else {
                    self.in_flight_comment_flushes.remove(&comment_id);
                }
            }
            StoredEvent::CommentCommandAttempted {
                principal,
                command_id,
                in_flight,
                request_digest,
            } => {
                let key = command_map_key(principal, command_id);
                if in_flight {
                    self.in_flight_comment_commands
                        .insert(key, request_digest.unwrap_or_default());
                } else {
                    self.in_flight_comment_commands.remove(&key);
                }
            }
            StoredEvent::ExternalAliasMerged {
                provisional_issue_id,
                canonical_issue_id,
                alias_key,
            } => {
                self.external_aliases.insert(alias_key, canonical_issue_id);
                if provisional_issue_id != canonical_issue_id {
                    self.issue_redirects
                        .insert(provisional_issue_id, canonical_issue_id);
                    // Reparent comments
                    if let Some(mut prov_comments) = self.comments.remove(&provisional_issue_id) {
                        for c in &mut prov_comments {
                            c.issue_id = canonical_issue_id;
                        }
                        self.comments
                            .entry(canonical_issue_id)
                            .or_default()
                            .extend(prov_comments);
                    }
                    // Reparent runs
                    for run in self.runs.values_mut() {
                        if run.issue_id == provisional_issue_id {
                            run.issue_id = canonical_issue_id;
                        }
                    }
                    // Reparent inbox items
                    for user_inbox in self.inbox.values_mut() {
                        if let Some(mut item) = user_inbox.remove(&provisional_issue_id) {
                            item.issue_id = canonical_issue_id;
                            user_inbox.entry(canonical_issue_id).or_insert(item);
                        }
                    }
                    // Reparent held runs inside approval_meta
                    for meta in self.approval_meta.values_mut() {
                        if let Some(held) = &mut meta.held_run
                            && held.issue_id == provisional_issue_id
                        {
                            held.issue_id = canonical_issue_id;
                        }
                    }
                    // Reparent issue hops & ancestors
                    let prov_key = provisional_issue_id.to_string();
                    let canon_key = canonical_issue_id.to_string();
                    if let Some(h) = self.issue_hops.remove(&prov_key) {
                        self.issue_hops.entry(canon_key.clone()).or_insert(h);
                    }
                    if let Some(a) = self.issue_ancestors.remove(&prov_key) {
                        self.issue_ancestors.entry(canon_key.clone()).or_insert(a);
                    }
                    // Reparent harness_sessions keyed by "{provisional_issue_id}:{bot_id}"
                    let prov_prefix = format!("{provisional_issue_id}:");
                    let moved_sessions: Vec<(String, crate::harness::HarnessSessionBinding)> = self
                        .harness_sessions
                        .keys()
                        .filter(|k| k.starts_with(&prov_prefix))
                        .cloned()
                        .collect::<Vec<_>>()
                        .into_iter()
                        .filter_map(|k| self.harness_sessions.remove(&k).map(|v| (k, v)))
                        .collect();
                    for (old_key, binding) in moved_sessions {
                        let suffix = &old_key[prov_prefix.len()..];
                        let new_key = format!("{canonical_issue_id}:{suffix}");
                        self.harness_sessions.entry(new_key).or_insert(binding);
                    }
                    // Remove provisional duplicate if canonical already exists
                    if self.issues.contains_key(&canonical_issue_id) {
                        self.issues.remove(&provisional_issue_id);
                    } else if let Some(mut moved) = self.issues.remove(&provisional_issue_id) {
                        moved.issue_id = canonical_issue_id;
                        self.issues.insert(canonical_issue_id, moved);
                    }
                }
            }
            StoredEvent::CreateIntentUpserted(intent) => {
                let cmd_key = command_map_key(intent.principal_uuid, intent.command_id.as_uuid());
                self.create_intent_commands
                    .insert(cmd_key, intent.intent_id);
                self.create_intents.insert(intent.intent_id, intent);
            }
            StoredEvent::IssueUpstreamVersionRecorded {
                issue_id,
                upstream_version,
            } => {
                self.issue_upstream_versions
                    .insert(issue_id, upstream_version);
            }
            StoredEvent::RoutingReceiptUpserted {
                receipt,
                routing_revision,
                source_text,
            } => {
                if let Some(text) = source_text {
                    self.routing_source_texts
                        .insert(receipt.message_id.as_uuid(), text);
                }
                let key = format!("{}:{}", receipt.profile_id, receipt.lead_bot_id);
                self.routing_revisions.insert(key, routing_revision);
                self.routing_receipts.insert(receipt.receipt_id, receipt);
            }
            StoredEvent::RoutingReceiptAttemptBound {
                receipt_id,
                routing_revision,
                internal_thread_id,
                run_id,
            } => {
                // Keep a receipt revision's bound attempt immutable once recorded.
                self.routing_receipt_runs
                    .entry((receipt_id, routing_revision))
                    .or_insert((internal_thread_id, run_id));
            }
            StoredEvent::SquadIntakeUpserted(item) => {
                if let Some(existing) = self
                    .squad_intake_items
                    .iter_mut()
                    .find(|i| i.intake_id == item.intake_id)
                {
                    *existing = item;
                } else {
                    self.squad_intake_items.push(item);
                }
            }
            StoredEvent::BotCapacityRevisionSet {
                bot_id,
                capacity_revision,
            } => {
                self.bot_capacity_revisions
                    .insert(bot_id.to_string(), capacity_revision);
            }
            StoredEvent::BotSlotQueueUpdated {
                bot_id,
                waiting,
                in_progress,
                up_next,
            } => {
                let k = bot_id.to_string();
                self.bot_waiting_queue.insert(k.clone(), waiting);
                self.bot_in_progress_queue.insert(k.clone(), in_progress);
                self.bot_up_next_queue.insert(k, up_next);
            }
            StoredEvent::SoulDocumentUpdated {
                bot_id,
                markdown,
                revision,
            } => {
                self.soul_documents
                    .insert(bot_id.to_string(), (markdown, revision));
            }
            StoredEvent::PendingAuditRecorded(audit) => {
                self.pending_audits.insert(audit.key.clone(), audit);
            }
            StoredEvent::PendingAuditFlushed { key } => {
                self.pending_audits.remove(&key);
            }
        }
    }
}

/// Event emitted to live subscribers with sequence & optional target scoping metadata.
#[derive(Debug, Clone)]
pub struct BroadcastEvent {
    pub sequence: Sequence,
    pub target_hint: EventTargetHint,
    pub event: SomadEvent,
    pub peer_tainted: bool,
    pub inbox_principal: Option<Uuid>,
}

/// Identifies which subscription streams should receive a durable event.
#[derive(Debug, Clone)]
pub enum EventTargetHint {
    Directory,
    Workspace(WorkspaceId),
    Project(ProjectId),
    Issue {
        project_id: ProjectId,
        issue_id: IssueId,
    },
    RunLog(RunId),
    Inbox,
    Approvals,
    Thread(ThreadId),
    Automation(WorkspaceId),
    PeerHandoffs,
    Catalog,
    BotInspector(BotId),
}

impl EventTargetHint {
    pub fn matches(&self, target: &SomadSubscriptionTarget) -> bool {
        match (self, target) {
            (Self::Directory, SomadSubscriptionTarget::Directory)
            | (Self::Inbox, SomadSubscriptionTarget::Inbox)
            | (Self::Approvals, SomadSubscriptionTarget::Approvals)
            | (Self::PeerHandoffs, SomadSubscriptionTarget::PeerHandoffs)
            | (Self::Catalog, SomadSubscriptionTarget::Catalog { .. }) => true,
            (Self::Workspace(a), SomadSubscriptionTarget::Workspace { workspace_id })
            | (Self::Automation(a), SomadSubscriptionTarget::Automation { workspace_id }) => {
                a == workspace_id
            }
            (Self::Project(a), SomadSubscriptionTarget::Project { project_id }) => a == project_id,
            (
                Self::Issue {
                    project_id,
                    issue_id: _,
                },
                SomadSubscriptionTarget::Project { project_id: p },
            ) => project_id == p,
            (Self::Issue { issue_id, .. }, SomadSubscriptionTarget::Issue { issue_id: i }) => {
                issue_id == i
            }
            (Self::RunLog(a), SomadSubscriptionTarget::RunLog { run_id }) => a == run_id,
            (Self::Thread(a), SomadSubscriptionTarget::Thread { thread_id }) => a == thread_id,
            (Self::BotInspector(a), SomadSubscriptionTarget::BotInspector { bot_id, .. }) => {
                a == bot_id
            }
            _ => false,
        }
    }
}

/// Return payload from [`EventStore::move_squad_member`].
pub type SquadMoveOutcome = (
    Vec<SquadRecord>,
    Vec<synapse::somad::HostQualifiedId>,
    Sequence,
    Vec<SquadRecord>,
);

/// Single-writer durable event store backed by `snapshot.json` + `events.wal.jsonl`.
/// RAII reservation holding an in-flight `(principal, command_id) -> request_digest` claim.
pub struct CommandReservationGuard {
    map: std::sync::Arc<std::sync::Mutex<BTreeMap<String, String>>>,
    key: String,
}

impl Drop for CommandReservationGuard {
    fn drop(&mut self) {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&self.key);
    }
}

pub struct EventStore {
    wal_path: PathBuf,
    snapshot_path: PathBuf,
    state: StoreState,
    wal_entries_since_compact: u64,
    retained_events: VecDeque<BroadcastEvent>,
    pending_broadcasts: Vec<BroadcastEvent>,
    in_flight_commands: std::sync::Arc<std::sync::Mutex<BTreeMap<String, String>>>,
}

impl EventStore {
    /// Atomically persists a bot move between squads (optionally bundled with `CommandRecorded`
    /// in a single WAL batch line) and returns updated records, removed IDs, and sequence.
    pub fn move_squad_member(
        &mut self,
        host_id: HostId,
        bot_id: BotId,
        from_squad_id: Option<SquadId>,
        to_squad_id: Option<SquadId>,
        command: Option<(Uuid, CommandId, String)>,
    ) -> Result<SquadMoveOutcome, ErrorCode> {
        if let Some(from_id) = from_squad_id
            && !self.state.squads.contains_key(&from_id)
        {
            return Err(ErrorCode::NotFound);
        }
        if let Some(to_id) = to_squad_id
            && !self.state.squads.contains_key(&to_id)
        {
            return Err(ErrorCode::NotFound);
        }
        if from_squad_id == to_squad_id {
            let all: Vec<_> = self.state.squads.values().cloned().collect();
            if let Some((principal, cmd_id, digest)) = command {
                self.record_command(
                    principal,
                    cmd_id,
                    digest,
                    SomadResponse::Squads {
                        squads: all.clone(),
                    },
                )
                .map_err(|_| ErrorCode::Internal)?;
            }
            return Ok((Vec::new(), Vec::new(), Sequence(self.state.high_water), all));
        }
        let mut updated_records = Vec::new();
        let mut wal_records = Vec::new();
        let mut removed_squad_ids = Vec::new();
        if let Some(from_id) = from_squad_id
            && let Some(mut sq) = self.state.squads.get(&from_id).cloned()
        {
            sq.member_bot_ids.retain(|m| *m != bot_id);
            if sq.leader_bot_id == Some(bot_id) {
                sq.leader_bot_id = None;
            }
            if sq.member_bot_ids.is_empty() {
                removed_squad_ids.push(synapse::somad::HostQualifiedId {
                    host_id,
                    resource_id: from_id.as_uuid(),
                });
            } else {
                updated_records.push(sq.clone());
            }
            wal_records.push(sq);
        }
        if let Some(to_id) = to_squad_id
            && let Some(mut sq) = self.state.squads.get(&to_id).cloned()
        {
            if !sq.member_bot_ids.contains(&bot_id) {
                sq.member_bot_ids.push(bot_id);
            }
            updated_records.push(sq.clone());
            wal_records.push(sq);
        }
        let mut predicted: BTreeMap<SquadId, SquadRecord> = self.state.squads.clone();
        for sq in &wal_records {
            predicted.insert(sq.squad_id, sq.clone());
        }
        let all_squads: Vec<SquadRecord> = predicted.values().cloned().collect();
        let last_seq = if wal_records.is_empty() {
            Sequence(self.state.high_water)
        } else if let Some((principal, cmd_id, digest)) = command {
            self.append_with_command(
                StoredEvent::SquadMoved {
                    squads: wal_records,
                },
                principal,
                cmd_id,
                digest,
                SomadResponse::Squads {
                    squads: all_squads.clone(),
                },
            )
            .map_err(|_| ErrorCode::Internal)?
        } else {
            self.append(StoredEvent::SquadMoved {
                squads: wal_records,
            })
            .map_err(|_| ErrorCode::Internal)?
        };
        Ok((updated_records, removed_squad_ids, last_seq, all_squads))
    }
    /// Opens or initializes `<state_dir>/snapshot.json` and `<state_dir>/events.wal.jsonl`,
    /// repairing torn final WAL tails and rejecting mid-log corruption.
    #[allow(clippy::too_many_lines)]
    pub fn open(state_dir: &Path) -> std::io::Result<Self> {
        let wal_path = state_dir.join("events.wal.jsonl");
        let snapshot_path = state_dir.join("snapshot.json");
        let mut state =
            read_json_optional::<StoreState>(&snapshot_path)?.unwrap_or_else(StoreState::empty);
        let snap_seq = state.high_water;
        let mut wal_entries_since_compact = 0u64;

        if wal_path.exists() {
            let file = File::open(&wal_path)?;
            let mut reader = BufReader::new(file);
            let mut valid_len = 0u64;
            let mut truncated = false;
            let mut needs_trailing_newline = false;
            let mut buf: Vec<u8> = Vec::new();

            loop {
                buf.clear();
                let bytes_read = reader.read_until(b'\n', &mut buf)?;
                if bytes_read == 0 {
                    break;
                }
                let has_newline = buf.ends_with(b"\n");
                let mut trimmed = buf.as_slice();
                while trimmed.ends_with(b"\n") || trimmed.ends_with(b"\r") {
                    trimmed = &trimmed[..trimmed.len() - 1];
                }
                if trimmed.iter().all(u8::is_ascii_whitespace) {
                    valid_len += bytes_read as u64;
                    continue;
                }
                let parsed_opt = std::str::from_utf8(trimmed)
                    .ok()
                    .and_then(verify_and_parse_wal_line);
                let Some((sequence, end_sequence, event, checksum_ok)) = parsed_opt else {
                    if Self::has_valid_line_after(&mut reader)? {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "WAL corruption followed by valid records; refusing to truncate",
                        ));
                    }
                    truncated = true;
                    break;
                };
                if !checksum_ok {
                    if Self::has_valid_line_after(&mut reader)? {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "WAL checksum mismatch followed by valid records; refusing to truncate",
                        ));
                    }
                    truncated = true;
                    break;
                }
                if sequence > snap_seq {
                    let final_seq = end_sequence.unwrap_or(sequence);
                    state.apply(final_seq, event);
                    wal_entries_since_compact += 1;
                }
                valid_len += bytes_read as u64;
                if !has_newline {
                    needs_trailing_newline = true;
                    break;
                }
            }

            if truncated {
                let f = fs::OpenOptions::new().write(true).open(&wal_path)?;
                f.set_len(valid_len)?;
                f.sync_all()?;
                if let Some(parent) = wal_path.parent() {
                    sync_dir(parent)?;
                }
            } else if needs_trailing_newline {
                let mut f = open_private_append(&wal_path)?;
                f.write_all(b"\n")?;
                f.sync_all()?;
                if let Some(parent) = wal_path.parent() {
                    sync_dir(parent)?;
                }
            }
        }

        // Ensure snapshot exists on first boot so LogId is durable across restarts.
        if !snapshot_path.exists() {
            write_json_atomic(&snapshot_path, &state)?;
        }

        let mut store = Self {
            wal_path,
            snapshot_path,
            state,
            wal_entries_since_compact,
            retained_events: VecDeque::new(),
            pending_broadcasts: Vec::new(),
            in_flight_commands: std::sync::Arc::default(),
        };

        // ADR-0010 startup recovery: any in-flight ExternalCreateIntent becomes unknown_outcome.
        let stale_intents: Vec<crate::tracker_sync::ExternalCreateIntentRecord> = store
            .state
            .create_intents
            .values()
            .filter(|i| i.state == synapse::tracker::ExternalCreateIntentState::InFlight)
            .cloned()
            .collect();
        if !stale_intents.is_empty() {
            let mut batch = Vec::with_capacity(stale_intents.len());
            for mut intent in stale_intents {
                intent.state = synapse::tracker::ExternalCreateIntentState::UnknownOutcome;
                if intent.diagnostic.is_none() {
                    intent.diagnostic =
                        Some("daemon restarted while create_task was in_flight".to_owned());
                }
                batch.push(StoredEvent::CreateIntentUpserted(intent));
            }
            store.append(StoredEvent::Batch(batch))?;
        }

        Ok(store)
    }

    fn has_valid_line_after(reader: &mut BufReader<File>) -> std::io::Result<bool> {
        let mut probe: Vec<u8> = Vec::new();
        loop {
            probe.clear();
            let n = reader.read_until(b'\n', &mut probe)?;
            if n == 0 {
                return Ok(false);
            }
            let mut trimmed = probe.as_slice();
            while trimmed.ends_with(b"\n") || trimmed.ends_with(b"\r") {
                trimmed = &trimmed[..trimmed.len() - 1];
            }
            if let Ok(s) = std::str::from_utf8(trimmed)
                && let Some((_, _, _, true)) = verify_and_parse_wal_line(s)
            {
                return Ok(true);
            }
        }
    }

    pub fn log_id(&self) -> LogId {
        self.state.log_id
    }

    pub fn high_water(&self) -> Option<Sequence> {
        (self.state.high_water > 0).then_some(Sequence(self.state.high_water))
    }

    pub fn state(&self) -> &StoreState {
        &self.state
    }

    pub fn state_mut(&mut self) -> &mut StoreState {
        &mut self.state
    }

    pub fn retained_events(&self) -> &VecDeque<BroadcastEvent> {
        &self.retained_events
    }

    /// Appends an event to the WAL with per-line SHA-256 and `fsync`, updates projections,
    /// and compacts to `snapshot.json` when threshold is crossed.
    pub fn append(&mut self, event: StoredEvent) -> std::io::Result<Sequence> {
        self.append_with_span(event, 1)
    }

    /// Appends an event or batch atomically in a single WAL line, advancing `high_water` by `span`
    /// so every visible event inside the batch receives a strictly increasing, durable `Sequence`.
    pub fn append_with_span(&mut self, event: StoredEvent, span: u64) -> std::io::Result<Sequence> {
        let span = span.max(1);
        let first_seq = self.state.high_water + 1;
        let last_seq = self.state.high_water + span;
        let payload = serde_json::to_vec(&event)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let wal_line = WalLine {
            sequence: first_seq,
            end_sequence: (last_seq > first_seq).then_some(last_seq),
            event: event.clone(),
            sha256: sha256_hex(&payload),
        };
        let mut line = serde_json::to_vec(&wal_line)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        line.push(b'\n');

        let mut file = open_private_append(&self.wal_path)?;
        file.write_all(&line)?;
        file.sync_all()?;

        self.state.apply(last_seq, event);
        self.wal_entries_since_compact += 1;

        if self.wal_entries_since_compact >= DEFAULT_COMPACT_AFTER {
            // The WAL line is already durably synced and applied to in-memory state.
            // A failed checkpoint must not fail the committed append or trigger caller rollback.
            let _ = self.compact();
        }

        Ok(Sequence(first_seq))
    }

    /// Writes an atomic `0600` `snapshot.json` checkpoint and resets WAL compaction counter.
    pub fn compact(&mut self) -> std::io::Result<()> {
        write_json_atomic(&self.snapshot_path, &self.state)?;
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&self.wal_path)?;
        f.sync_all()?;
        if let Some(parent) = self.wal_path.parent() {
            sync_dir(parent)?;
        }
        self.wal_entries_since_compact = 0;
        Ok(())
    }

    /// Records a broadcast event for live subscription fan-out and replay buffer.
    pub fn record_broadcast(&mut self, evt: BroadcastEvent) {
        self.pending_broadcasts.push(evt.clone());
        self.retained_events.push_back(evt);
        while self.retained_events.len() > 2048 {
            if let Some(evicted) = self.retained_events.pop_front() {
                while self
                    .retained_events
                    .front()
                    .is_some_and(|e| e.sequence == evicted.sequence)
                {
                    self.retained_events.pop_front();
                }
            }
        }
    }

    /// Drains all broadcast events queued since the previous call in exact sequence order.
    pub fn drain_broadcasts(&mut self) -> Vec<BroadcastEvent> {
        std::mem::take(&mut self.pending_broadcasts)
    }

    /// Formats the durable external-ID alias key (`"<tracker_uuid>:<external_id>"`).
    pub fn external_alias_key(tracker_uuid: Uuid, external_id: &str) -> String {
        format!("{tracker_uuid}:{external_id}")
    }

    /// Resolves an [`IssueId`] through any forwarding tombstone redirects created by move merges.
    pub fn resolve_issue_id(&self, mut issue_id: IssueId) -> IssueId {
        for _ in 0..8 {
            if let Some(next) = self.state.issue_redirects.get(&issue_id).copied() {
                if next == issue_id {
                    break;
                }
                issue_id = next;
            } else {
                break;
            }
        }
        issue_id
    }

    /// Resolves an external issue ID to its canonical Soma [`IssueId`] via the durable alias table.
    pub fn lookup_external_issue_id(
        &self,
        tracker_uuid: Uuid,
        external_id: &str,
    ) -> Option<IssueId> {
        let key = Self::external_alias_key(tracker_uuid, external_id);
        self.state
            .external_aliases
            .get(&key)
            .copied()
            .map(|id| self.resolve_issue_id(id))
    }

    /// Order-independent GitLab/GitHub move reconciliation (`ADR-0010` §3.1).
    ///
    /// - Source-first: registers `(tracker_uuid, moved_to_id) -> canonical_id(source)`.
    /// - Destination-first: atomically merges `provisional_id` onto `canonical_id`, reparenting
    ///   comments, runs, approvals, inbox items, and `issue_hops`, and keeping `provisional_id`
    ///   as a forwarding tombstone alias.
    pub fn reconcile_external_move(
        &mut self,
        tracker_uuid: Uuid,
        source_external_id: &str,
        moved_to_external_id: &str,
    ) -> Result<IssueId, ErrorCode> {
        let src_key = Self::external_alias_key(tracker_uuid, source_external_id);
        let dst_key = Self::external_alias_key(tracker_uuid, moved_to_external_id);
        let canonical_id = self
            .state
            .external_aliases
            .get(&src_key)
            .copied()
            .map_or_else(
                || synapse::ids::derive_tracker_issue_id(tracker_uuid, source_external_id),
                |id| self.resolve_issue_id(id),
            );

        if let Some(existing_dst) = self
            .state
            .external_aliases
            .get(&dst_key)
            .copied()
            .map(|id| self.resolve_issue_id(id))
            && existing_dst != canonical_id
        {
            let mut batch = vec![
                StoredEvent::ExternalAliasRecorded {
                    alias_key: src_key,
                    canonical_issue_id: canonical_id,
                },
                StoredEvent::ExternalAliasMerged {
                    provisional_issue_id: existing_dst,
                    canonical_issue_id: canonical_id,
                    alias_key: dst_key,
                },
            ];
            let mut merged_broadcast = None;
            if let Some(dst_issue) = self.state.issues.get(&existing_dst).cloned()
                && let Some(mut merged) = self.state.issues.get(&canonical_id).cloned()
            {
                merged.project_id = dst_issue.project_id;
                merged.external_ref = dst_issue.external_ref;
                merged.title = dst_issue.title;
                merged.description = dst_issue.description;
                merged.status = dst_issue.status;
                merged.labels = dst_issue.labels;
                merged.priority = dst_issue.priority;
                merged.updated_at = dst_issue.updated_at;
                merged.revision = merged.revision.saturating_add(1);
                if let Some(dst_ver) = self
                    .state
                    .issue_upstream_versions
                    .get(&existing_dst)
                    .cloned()
                {
                    batch.push(StoredEvent::IssueUpstreamVersionRecorded {
                        issue_id: canonical_id,
                        upstream_version: dst_ver,
                    });
                }
                merged_broadcast = Some(merged.clone());
                batch.push(StoredEvent::IssueUpdated(merged));
            }
            let seq = self
                .append(StoredEvent::Batch(batch))
                .map_err(|_| ErrorCode::Internal)?;
            if let Some(issue) = merged_broadcast {
                self.record_broadcast(BroadcastEvent {
                    sequence: seq,
                    target_hint: EventTargetHint::Issue {
                        project_id: issue.project_id,
                        issue_id: canonical_id,
                    },
                    event: SomadEvent::IssueUpdated { issue },
                    peer_tainted: false,
                    inbox_principal: None,
                });
            }
        } else {
            self.append(StoredEvent::Batch(vec![
                StoredEvent::ExternalAliasRecorded {
                    alias_key: src_key,
                    canonical_issue_id: canonical_id,
                },
                StoredEvent::ExternalAliasRecorded {
                    alias_key: dst_key,
                    canonical_issue_id: canonical_id,
                },
            ]))
            .map_err(|_| ErrorCode::Internal)?;
        }
        Ok(canonical_id)
    }

    /// Checks whether `(principal, command_id)` already reserves an `ExternalCreateIntent`.
    pub fn find_create_intent_by_command(
        &self,
        principal: Uuid,
        command_id: CommandId,
    ) -> Option<&crate::tracker_sync::ExternalCreateIntentRecord> {
        let key = command_map_key(principal, command_id.as_uuid());
        let id = self.state.create_intent_commands.get(&key)?;
        self.state.create_intents.get(id)
    }

    /// Persists an `ExternalCreateIntentRecord` durably to the WAL.
    pub fn upsert_create_intent(
        &mut self,
        intent: crate::tracker_sync::ExternalCreateIntentRecord,
    ) -> Result<Sequence, ErrorCode> {
        self.append(StoredEvent::CreateIntentUpserted(intent))
            .map_err(|_| ErrorCode::Internal)
    }

    /// Lists all `ExternalCreateIntent` records belonging to `project_id`.
    pub fn list_create_intents(
        &self,
        project_id: ProjectId,
    ) -> Vec<synapse::tracker::ExternalCreateIntentSummary> {
        self.state
            .create_intents
            .values()
            .filter(|i| i.project_id == project_id)
            .map(crate::tracker_sync::ExternalCreateIntentRecord::to_summary)
            .collect()
    }

    /// Materializes a [`synapse::tracker::NormalizedTask`] into `EventStore`, recording its
    /// durable external-ID alias, upstream version, and `IssueCreated` / `IssueUpdated` event.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::missing_panics_doc
    )]
    pub fn materialize_external_task(
        &mut self,
        tracker_uuid: Uuid,
        tracker_alias: &str,
        provider_kind: synapse::tracker::TrackerProviderKind,
        project_id: ProjectId,
        task: &synapse::tracker::NormalizedTask,
        source_integrity: synapse::engram::authz::IntegrityTier,
    ) -> Result<IssueRecord, ErrorCode> {
        self.materialize_external_task_checked(
            tracker_uuid,
            tracker_alias,
            provider_kind,
            project_id,
            task,
            source_integrity,
            None,
        )
        .map(|(issue, _)| issue)
    }

    /// Materializes a normalized external task, skipping unchanged revisions/broadcasts
    /// and optionally preserving Soma overlay fields (`parent_id`, `stage`, assignees).
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::missing_panics_doc,
        clippy::type_complexity
    )]
    pub fn materialize_external_task_checked(
        &mut self,
        tracker_uuid: Uuid,
        tracker_alias: &str,
        provider_kind: synapse::tracker::TrackerProviderKind,
        project_id: ProjectId,
        task: &synapse::tracker::NormalizedTask,
        source_integrity: synapse::engram::authz::IntegrityTier,
        overlay: Option<(
            Option<IssueId>,
            Option<u32>,
            Vec<synapse::ids::PersonId>,
            Option<BotId>,
        )>,
    ) -> Result<(IssueRecord, bool), ErrorCode> {
        self.materialize_external_task_with_extras(
            tracker_uuid,
            tracker_alias,
            provider_kind,
            project_id,
            task,
            source_integrity,
            overlay,
            |_| Vec::new(),
        )
    }

    /// Materializes a normalized external task and appends `build_extras(&issue)` in the same
    /// atomic `StoredEvent::Batch` WAL commit (`High #4`).
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::missing_panics_doc,
        clippy::type_complexity
    )]
    pub fn materialize_external_task_with_extras<F>(
        &mut self,
        tracker_uuid: Uuid,
        tracker_alias: &str,
        provider_kind: synapse::tracker::TrackerProviderKind,
        project_id: ProjectId,
        task: &synapse::tracker::NormalizedTask,
        source_integrity: synapse::engram::authz::IntegrityTier,
        overlay: Option<(
            Option<IssueId>,
            Option<u32>,
            Vec<synapse::ids::PersonId>,
            Option<BotId>,
        )>,
        build_extras: F,
    ) -> Result<(IssueRecord, bool), ErrorCode>
    where
        F: FnOnce(&IssueRecord) -> Vec<StoredEvent>,
    {
        if let Some(moved_to) = &task.moved_to_external_id {
            let _ = self.reconcile_external_move(tracker_uuid, &task.external_id, moved_to)?;
        }
        let alias_key = Self::external_alias_key(tracker_uuid, &task.external_id);
        let canonical_id = self
            .lookup_external_issue_id(tracker_uuid, &task.external_id)
            .unwrap_or_else(|| {
                synapse::ids::derive_tracker_issue_id(tracker_uuid, &task.external_id)
            });

        let sync_state = if task.status_conflict.as_ref().is_some_and(|c| !c.is_empty()) {
            synapse::tracker::IssueSyncState::Conflict
        } else {
            synapse::tracker::IssueSyncState::Synced
        };
        let priority = match task.priority.as_deref() {
            Some("urgent") => IssuePriority::Urgent,
            Some("high") => IssuePriority::High,
            Some("low") => IssuePriority::Low,
            Some("none") => IssuePriority::None,
            _ => IssuePriority::Medium,
        };
        let ext_ref = synapse::tracker::ExternalIssueRef {
            provider: provider_kind,
            tracker_alias: tracker_alias.to_owned(),
            external_id: task.external_id.clone(),
            display: task.display.clone(),
            url: task.url.clone(),
        };
        let updated_at =
            synapse::ids::Timestamp::parse(&task.updated_at).unwrap_or_else(|_| now_timestamp());

        let (issue, is_new) = if let Some(mut existing) =
            self.state.issues.get(&canonical_id).cloned()
        {
            if task.moved_to_external_id.is_some()
                && existing.project_id != project_id
                && existing
                    .external_ref
                    .as_ref()
                    .is_some_and(|r| r.external_id != task.external_id)
            {
                let extras = build_extras(&existing);
                if !extras.is_empty() {
                    self.append(StoredEvent::Batch(extras))
                        .map_err(|_| ErrorCode::Internal)?;
                }
                return Ok((existing, false));
            }
            let prev_ver = self.state.issue_upstream_versions.get(&canonical_id);
            let same_body = task
                .body
                .as_ref()
                .is_none_or(|b| b == &existing.description);
            if prev_ver.is_some_and(|v| v == &task.upstream_version)
                && existing.project_id == project_id
                && existing.title == task.title
                && same_body
                && existing.status == task.status_key
                && existing.labels == task.labels
                && existing.priority == priority
                && existing.sync_state == sync_state
                && overlay.is_none()
            {
                let extras = build_extras(&existing);
                if !extras.is_empty() {
                    self.append(StoredEvent::Batch(extras))
                        .map_err(|_| ErrorCode::Internal)?;
                }
                return Ok((existing, false));
            }
            if existing.project_id != project_id && task.moved_to_external_id.is_none() {
                existing.project_id = project_id;
            }
            existing.title.clone_from(&task.title);
            if let Some(b) = &task.body {
                existing.description.clone_from(b);
            }
            existing.status.clone_from(&task.status_key);
            existing.labels.clone_from(&task.labels);
            existing.priority = priority;
            existing.external_ref = Some(ext_ref);
            existing.sync_state = sync_state;
            existing.source_integrity = source_integrity;
            if let Some((parent_id, stage, human_assignees, bot_assignee)) = overlay {
                existing.parent_id = parent_id;
                existing.stage = stage;
                existing.human_assignees = human_assignees;
                existing.bot_assignee = bot_assignee;
            }
            existing.revision = existing.revision.saturating_add(1);
            existing.updated_at = updated_at;
            (existing, false)
        } else {
            let key_prefix = self
                .state
                .projects
                .get(&project_id)
                .map_or_else(|| "EXT".to_owned(), |p| p.key_prefix.clone());
            let next_num = self
                .state
                .issue_counters
                .get(&project_id)
                .copied()
                .unwrap_or(0)
                + 1;
            let key_str = format!("{key_prefix}-{next_num}");
            let key = IssueKey::parse(&key_str)
                .unwrap_or_else(|_| IssueKey::parse("EXT-1").expect("static fallback key valid"));
            let (parent_id, stage, human_assignees, bot_assignee) =
                overlay.unwrap_or((None, None, Vec::new(), None));
            let rec = IssueRecord {
                issue_id: canonical_id,
                key,
                project_id,
                title: task.title.clone(),
                description: task.body.clone().unwrap_or_default(),
                status: task.status_key.clone(),
                priority,
                parent_id,
                stage,
                blocked_by: Vec::new(),
                properties: BTreeMap::new(),
                external_ref: Some(ext_ref),
                human_assignees,
                bot_assignee,
                labels: task.labels.clone(),
                sync_state,
                source_integrity,
                revision: 1,
                updated_at,
            };
            (rec, true)
        };

        let mut batch = vec![
            StoredEvent::ExternalAliasRecorded {
                alias_key,
                canonical_issue_id: canonical_id,
            },
            StoredEvent::IssueUpstreamVersionRecorded {
                issue_id: canonical_id,
                upstream_version: task.upstream_version.clone(),
            },
        ];
        if is_new {
            batch.push(StoredEvent::IssueCreated(issue.clone()));
        } else {
            batch.push(StoredEvent::IssueUpdated(issue.clone()));
        }
        batch.extend(build_extras(&issue));
        let seq = self
            .append(StoredEvent::Batch(batch))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id,
                issue_id: canonical_id,
            },
            event: SomadEvent::IssueUpdated {
                issue: issue.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok((issue, true))
    }

    /// Appends a mutation event together with its `CommandRecorded` entry in a single atomic WAL line.
    pub fn append_with_command(
        &mut self,
        event: StoredEvent,
        principal: Uuid,
        command_id: CommandId,
        request_digest: String,
        response: SomadResponse,
    ) -> std::io::Result<Sequence> {
        let cmd_evt = StoredEvent::CommandRecorded {
            principal,
            command_id: command_id.as_uuid(),
            request_digest,
            response,
        };
        self.append(StoredEvent::Batch(vec![event, cmd_evt]))
    }

    /// Idempotently reconciles declarative TOML workspaces/projects/workflows/squads/autopilots
    /// and deterministic per-bot standing sessions. In `mode = "personal"` with zero declared
    /// workspaces, auto-seeds a deterministic default workspace, project, and workflow.
    #[allow(clippy::too_many_lines)]
    pub fn bootstrap_from_config(&mut self, cfg: &SomadConfig) -> std::io::Result<()> {
        let host_id = cfg.host.id;

        if cfg.workspaces.is_empty() && cfg.mode == DeploymentMode::Personal {
            let ws_id = WorkspaceId::from_uuid(Uuid::new_v5(&host_id, b"ws:default"));
            if !self.state.workspaces.contains_key(&ws_id) {
                self.append(StoredEvent::WorkspaceUpserted(WorkspaceRecord {
                    workspace_id: ws_id,
                    slug: "personal".to_owned(),
                    display_name: "Personal".to_owned(),
                    revision: 1,
                }))?;
            }
            let proj_id = ProjectId::from_uuid(Uuid::new_v5(&host_id, b"proj:default"));
            if !self.state.projects.contains_key(&proj_id) {
                self.append(StoredEvent::ProjectUpserted(ProjectRecord {
                    project_id: proj_id,
                    workspace_id: ws_id,
                    key_prefix: "SOMA".to_owned(),
                    name: "Inbox & Tasks".to_owned(),
                    execution_mode: ExecutionMode::InPlace,
                    resources: Vec::new(),
                    saved_views: Vec::new(),
                    lead_thread_id: None,
                    private_chat: None,
                    tracker_binding: None,
                    tracker_health: None,
                    revision: 1,
                }))?;
                self.append(StoredEvent::WorkflowUpserted(default_workflow(proj_id)))?;
            }
        }

        let mut ws_ids_by_slug = BTreeMap::new();
        for (slug, ws) in &cfg.workspaces {
            let ws_id = WorkspaceId::from_uuid(
                ws.id
                    .unwrap_or_else(|| Uuid::new_v5(&host_id, format!("ws:{slug}").as_bytes())),
            );
            ws_ids_by_slug.insert(slug.clone(), ws_id);
            if !self.state.workspaces.contains_key(&ws_id) {
                self.append(StoredEvent::WorkspaceUpserted(WorkspaceRecord {
                    workspace_id: ws_id,
                    slug: slug.clone(),
                    display_name: ws.display_name.clone(),
                    revision: 1,
                }))?;
            }
        }

        for (slug, proj) in &cfg.projects {
            let ws_id = ws_ids_by_slug
                .get(&proj.workspace)
                .copied()
                .unwrap_or_else(|| {
                    WorkspaceId::from_uuid(Uuid::new_v5(
                        &host_id,
                        format!("ws:{}", proj.workspace).as_bytes(),
                    ))
                });
            let proj_id = ProjectId::from_uuid(
                proj.id
                    .unwrap_or_else(|| Uuid::new_v5(&host_id, format!("proj:{slug}").as_bytes())),
            );
            if let Some(existing) = self.state.projects.get(&proj_id).cloned() {
                // Static bootstrap records never alias standing bot threads (`thread:{bot_slug}`).
                // Per-viewer `private_chat` / `lead_thread_id` bindings are computed dynamically.
                if existing.lead_thread_id.is_some() || existing.private_chat.is_some() {
                    let mut updated = existing;
                    updated.lead_thread_id = None;
                    updated.private_chat = None;
                    updated.revision = updated.revision.saturating_add(1);
                    self.append(StoredEvent::ProjectUpserted(updated))?;
                }
            } else {
                self.append(StoredEvent::ProjectUpserted(ProjectRecord {
                    project_id: proj_id,
                    workspace_id: ws_id,
                    key_prefix: proj.key_prefix.clone(),
                    name: proj.name.clone(),
                    execution_mode: proj.execution_mode,
                    resources: proj
                        .resources
                        .iter()
                        .map(|r| ProjectResource {
                            kind: r.kind.clone(),
                            label: r.label.clone(),
                            locator: r.locator.clone(),
                        })
                        .collect(),
                    saved_views: proj
                        .saved_views
                        .iter()
                        .map(|v| SavedView {
                            view_id: v.view_id.clone(),
                            name: v.name.clone(),
                            filter_expr: v.filter_expr.clone(),
                        })
                        .collect(),
                    lead_thread_id: None,
                    private_chat: None,
                    tracker_binding: None,
                    tracker_health: None,
                    revision: 1,
                }))?;
                let wf = if proj.workflow.is_empty() {
                    default_workflow(proj_id)
                } else {
                    WorkflowDefinition {
                        project_id: proj_id,
                        name: proj.name.clone(),
                        columns: proj
                            .workflow
                            .iter()
                            .map(|c| WorkflowColumn {
                                key: c.key.clone(),
                                label: c.label.clone(),
                                category: c.category.clone(),
                                position: c.position,
                                handoff_bot: c.handoff_bot.as_deref().and_then(|bref| {
                                    let bslug = bref.strip_prefix("bot:").unwrap_or(bref);
                                    cfg.bots.get(bslug).map(|b| BotId::from_uuid(b.id))
                                }),
                                starts_run_on_enter: c.starts_run_on_enter,
                                allowed_next: c.allowed_next.clone(),
                            })
                            .collect(),
                        revision: 1,
                    }
                };
                self.append(StoredEvent::WorkflowUpserted(wf))?;
            }
        }

        for (slug, squad) in &cfg.squads {
            let ws_id = ws_ids_by_slug
                .get(&squad.workspace)
                .copied()
                .unwrap_or_else(|| {
                    WorkspaceId::from_uuid(Uuid::new_v5(
                        &host_id,
                        format!("ws:{}", squad.workspace).as_bytes(),
                    ))
                });
            let squad_id = SquadId::from_uuid(
                squad
                    .id
                    .unwrap_or_else(|| Uuid::new_v5(&host_id, format!("squad:{slug}").as_bytes())),
            );
            if !self.state.squads.contains_key(&squad_id) {
                let leader_bot_id = squad.leader.as_deref().and_then(|l| {
                    let bslug = l.strip_prefix("bot:").unwrap_or(l);
                    cfg.bots.get(bslug).map(|b| BotId::from_uuid(b.id))
                });
                let member_bot_ids = squad
                    .members
                    .iter()
                    .filter_map(|m| {
                        let bslug = m.strip_prefix("bot:").unwrap_or(m);
                        cfg.bots.get(bslug).map(|b| BotId::from_uuid(b.id))
                    })
                    .collect();
                self.append(StoredEvent::SquadUpserted(SquadRecord {
                    squad_id,
                    workspace_id: ws_id,
                    name: squad.name.clone(),
                    mode: squad.mode,
                    leader_bot_id,
                    member_bot_ids,
                }))?;
            }
        }

        for (slug, auto) in &cfg.autopilots {
            let ws_id = ws_ids_by_slug
                .get(&auto.workspace)
                .copied()
                .unwrap_or_else(|| {
                    WorkspaceId::from_uuid(Uuid::new_v5(
                        &host_id,
                        format!("ws:{}", auto.workspace).as_bytes(),
                    ))
                });
            let autopilot_id =
                AutopilotId::from_uuid(auto.id.unwrap_or_else(|| {
                    Uuid::new_v5(&host_id, format!("autopilot:{slug}").as_bytes())
                }));
            if !self.state.autopilots.contains_key(&autopilot_id) {
                let bslug = auto
                    .target_bot
                    .strip_prefix("bot:")
                    .unwrap_or(&auto.target_bot);
                if let Some(bot) = cfg.bots.get(bslug) {
                    self.append(StoredEvent::AutopilotUpserted(AutopilotRecord {
                        autopilot_id,
                        workspace_id: ws_id,
                        name: auto.name.clone(),
                        trigger: auto.trigger.clone(),
                        enabled: auto.enabled,
                        target_bot_id: BotId::from_uuid(bot.id),
                    }))?;
                }
            }
        }

        // Deterministic standing session/thread for each declared bot.
        for (slug, bot) in &cfg.bots {
            let session_id =
                SessionId::from_uuid(Uuid::new_v5(&host_id, format!("session:{slug}").as_bytes()));
            let thread_id =
                ThreadId::from_uuid(Uuid::new_v5(&host_id, format!("thread:{slug}").as_bytes()));
            if !self.state.sessions.contains_key(&thread_id) {
                let seq = self.append(StoredEvent::SessionCreated(SessionRecord {
                    session_id,
                    thread_id,
                    title: bot.display_name.clone().unwrap_or_else(|| slug.clone()),
                    peer_tainted: false,
                    latest_sequence: Sequence(0),
                    kind: SessionKind::Standing {
                        bot_id: Some(BotId::from_uuid(bot.id)),
                    },
                }))?;
                if let Some(s) = self.state.sessions.get_mut(&thread_id) {
                    s.latest_sequence = seq;
                }
            }
        }

        Ok(())
    }

    /// Returns the owning viewer principal UUID for a `SessionKind::ProjectChat` thread, if any.
    pub fn session_owner(&self, thread_id: ThreadId) -> Option<Uuid> {
        self.state.session_owners.get(&thread_id).copied()
    }

    /// Ensures a durable per-`(project_id, owner_principal, lead_bot_id)` private project chat
    /// session exists in the WAL and materialized state without aliasing standing bot threads.
    #[allow(clippy::too_many_arguments)]
    pub fn ensure_project_chat_session(
        &mut self,
        session_id: SessionId,
        thread_id: ThreadId,
        workspace_id: WorkspaceId,
        project_id: ProjectId,
        lead_bot_id: BotId,
        title: String,
        owner_principal: Uuid,
    ) -> Result<SessionRecord, ErrorCode> {
        if let Some(existing) = self.state.sessions.get(&thread_id) {
            return Ok(existing.clone());
        }
        let mut session = SessionRecord {
            session_id,
            thread_id,
            title,
            peer_tainted: false,
            latest_sequence: Sequence(0),
            kind: SessionKind::ProjectChat {
                workspace_id,
                project_id,
                lead_bot_id,
            },
        };
        let seq = self
            .append(StoredEvent::ProjectChatSessionCreated {
                session: session.clone(),
                owner_principal,
            })
            .map_err(|_| ErrorCode::Internal)?;
        session.latest_sequence = seq;
        if let Some(s) = self.state.sessions.get_mut(&thread_id) {
            s.latest_sequence = seq;
        }
        Ok(session)
    }

    /// Checks `CommandId` idempotency rules, including active in-flight reservations.
    pub fn check_command(
        &self,
        principal: Uuid,
        command_id: CommandId,
        request_digest: &str,
    ) -> Result<Option<SomadResponse>, ErrorCode> {
        if let Some(cached) = self.check_persisted_command(principal, command_id, request_digest)? {
            return Ok(Some(cached));
        }
        let cmd_key = command_map_key(principal, command_id.as_uuid());
        let guard = self
            .in_flight_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing_digest) = guard.get(&cmd_key) {
            if existing_digest != request_digest {
                return Err(ErrorCode::CommandIdTaken);
            }
            return Err(ErrorCode::Unavailable);
        }
        Ok(None)
    }

    /// Checks persisted `CommandId` state (receipts, create intents, uncertain comments)
    /// without checking the caller's own in-process reservation.
    pub fn check_persisted_command(
        &self,
        principal: Uuid,
        command_id: CommandId,
        request_digest: &str,
    ) -> Result<Option<SomadResponse>, ErrorCode> {
        if command_id.is_server_reserved() {
            return Err(ErrorCode::ReservedCommandId);
        }
        let cmd_key = command_map_key(principal, command_id.as_uuid());
        if let Some(existing) = self.state.commands.get(&cmd_key) {
            if existing.request_digest == request_digest {
                return Ok(Some(existing.response.clone()));
            }
            return Err(ErrorCode::CommandIdTaken);
        }
        if let Some(intent_id) = self.state.create_intent_commands.get(&cmd_key)
            && let Some(intent) = self.state.create_intents.get(intent_id)
        {
            if intent.request_digest != request_digest {
                return Err(ErrorCode::CommandIdTaken);
            }
            if intent.state == synapse::tracker::ExternalCreateIntentState::Committed
                && let Some(iid) = intent.resolved_issue_id
                && let Some(issue) = self.state.issues.get(&iid)
            {
                return Ok(Some(SomadResponse::Issue {
                    issue: issue.clone(),
                }));
            }
            if matches!(
                intent.state,
                synapse::tracker::ExternalCreateIntentState::InFlight
                    | synapse::tracker::ExternalCreateIntentState::UnknownOutcome
                    | synapse::tracker::ExternalCreateIntentState::Discarded
            ) {
                return Err(ErrorCode::Unavailable);
            }
        }
        if let Some(saved_digest) = self.state.in_flight_comment_commands.get(&cmd_key) {
            if !saved_digest.is_empty() && saved_digest != request_digest {
                return Err(ErrorCode::CommandIdTaken);
            }
            return Err(ErrorCode::Unavailable);
        }
        Ok(None)
    }

    /// Reserves `(principal, command_id)` with `request_digest` before any provider I/O.
    ///
    /// Returns `CommandIdTaken` if a concurrent request already holds the same ID with a
    /// different digest, or `Unavailable` if an identical concurrent request is in flight.
    pub fn reserve_command(
        &self,
        principal: Uuid,
        command_id: CommandId,
        request_digest: &str,
    ) -> Result<CommandReservationGuard, ErrorCode> {
        let key = command_map_key(principal, command_id.as_uuid());
        let mut guard = self
            .in_flight_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing_digest) = guard.get(&key) {
            if existing_digest != request_digest {
                return Err(ErrorCode::CommandIdTaken);
            }
            return Err(ErrorCode::Unavailable);
        }
        guard.insert(key.clone(), request_digest.to_owned());
        Ok(CommandReservationGuard {
            map: std::sync::Arc::clone(&self.in_flight_commands),
            key,
        })
    }

    /// Records a completed command response for future idempotent retries.
    pub fn record_command(
        &mut self,
        principal: Uuid,
        command_id: CommandId,
        request_digest: String,
        response: SomadResponse,
    ) -> std::io::Result<()> {
        let _ = self.append(StoredEvent::CommandRecorded {
            principal,
            command_id: command_id.as_uuid(),
            request_digest,
            response,
        })?;
        Ok(())
    }

    /// Atomically commits a command response together with a durable pending audit record.
    pub fn record_command_with_audit(
        &mut self,
        principal: Uuid,
        command_id: CommandId,
        request_digest: String,
        response: SomadResponse,
        audit: PendingAudit,
    ) -> std::io::Result<()> {
        let _ = self.append_atomic_batch(vec![
            StoredEvent::CommandRecorded {
                principal,
                command_id: command_id.as_uuid(),
                request_digest,
                response,
            },
            StoredEvent::PendingAuditRecorded(audit),
        ])?;
        Ok(())
    }

    /// Returns durable pending audit records waiting to be flushed to the ledger.
    pub fn pending_audits(&self) -> Vec<PendingAudit> {
        self.state.pending_audits.values().cloned().collect()
    }

    /// Persists a single durable pending audit record (e.g., when a direct denial write fails).
    pub fn record_pending_audit(&mut self, audit: PendingAudit) -> std::io::Result<()> {
        let _ = self.append(StoredEvent::PendingAuditRecorded(audit))?;
        Ok(())
    }

    /// Marks a durable pending audit record as successfully delivered to the ledger.
    pub fn mark_audit_flushed(&mut self, key: &str) -> std::io::Result<()> {
        if !self.state.pending_audits.contains_key(key) {
            return Ok(());
        }
        let _ = self.append(StoredEvent::PendingAuditFlushed {
            key: key.to_owned(),
        })?;
        Ok(())
    }

    /// Persists a `RoutingReceipt` and advances the `(profile_id, lead_bot_id)` routing revision.
    pub fn upsert_routing_receipt(
        &mut self,
        receipt: synapse::somad::RoutingReceipt,
        routing_revision: u64,
    ) -> std::io::Result<Sequence> {
        self.upsert_routing_receipt_with_text(receipt, routing_revision, None)
    }

    /// Persists a `RoutingReceipt` along with optional originating message text for reroutes.
    pub fn upsert_routing_receipt_with_text(
        &mut self,
        receipt: synapse::somad::RoutingReceipt,
        routing_revision: u64,
        source_text: Option<String>,
    ) -> std::io::Result<Sequence> {
        let seq = self.append(StoredEvent::RoutingReceiptUpserted {
            receipt: receipt.clone(),
            routing_revision,
            source_text,
        })?;
        self.pending_broadcasts.push(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::BotInspector(receipt.lead_bot_id),
            event: SomadEvent::RoutingReceiptUpdated { receipt },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(seq)
    }

    /// Appends an arbitrary batch of durable events as ONE atomic, synced WAL line.
    pub fn append_atomic_batch(&mut self, events: Vec<StoredEvent>) -> std::io::Result<Sequence> {
        self.append(StoredEvent::Batch(events))
    }

    /// Appends an arbitrary batch of durable events as ONE atomic WAL line reserving `span` sequences.
    pub fn append_atomic_batch_with_span(
        &mut self,
        events: Vec<StoredEvent>,
        span: u64,
    ) -> std::io::Result<Sequence> {
        self.append_with_span(StoredEvent::Batch(events), span)
    }

    /// Commits a `SquadIntakeItem` and its `CommandRecorded` receipt atomically in one WAL line.
    pub fn commit_squad_intake_with_command(
        &mut self,
        item: synapse::somad::SquadIntakeItem,
        principal: Uuid,
        command_id: CommandId,
        request_digest: String,
        response: SomadResponse,
        audit: PendingAudit,
    ) -> std::io::Result<Sequence> {
        self.append(StoredEvent::Batch(vec![
            StoredEvent::SquadIntakeUpserted(item),
            StoredEvent::CommandRecorded {
                principal,
                command_id: command_id.as_uuid(),
                request_digest,
                response,
            },
            StoredEvent::PendingAuditRecorded(audit),
        ]))
    }

    /// Commits a bot's `soul.md` revision and/or `capacity_revision` update atomically.
    pub fn commit_bot_config_revisions(
        &mut self,
        bot_id: BotId,
        soul: Option<(String, u64)>,
        capacity_revision: Option<u64>,
    ) -> std::io::Result<Sequence> {
        let mut batch = Vec::new();
        if let Some((markdown, revision)) = soul {
            batch.push(StoredEvent::SoulDocumentUpdated {
                bot_id,
                markdown,
                revision,
            });
        }
        if let Some(cap_rev) = capacity_revision {
            batch.push(StoredEvent::BotCapacityRevisionSet {
                bot_id,
                capacity_revision: cap_rev,
            });
        }
        self.append(StoredEvent::Batch(batch))
    }

    /// Records a `BroadcastEvent` into `pending_broadcasts` for external callers building atomic batches.
    pub fn push_broadcast(&mut self, event: BroadcastEvent) {
        self.pending_broadcasts.push(event);
    }

    /// Persists a `SquadIntakeItem` in the durable WAL.
    pub fn upsert_squad_intake(
        &mut self,
        item: synapse::somad::SquadIntakeItem,
    ) -> std::io::Result<Sequence> {
        self.append(StoredEvent::SquadIntakeUpserted(item))
    }

    /// Persists a worker bot's `capacity_revision` (bumped only on limit config changes).
    pub fn set_bot_capacity_revision(
        &mut self,
        bot_id: BotId,
        capacity_revision: u64,
    ) -> std::io::Result<Sequence> {
        self.append(StoredEvent::BotCapacityRevisionSet {
            bot_id,
            capacity_revision,
        })
    }

    /// Persists a worker bot's slot queues (`waiting`, `in_progress`, `up_next`).
    pub fn update_bot_slot_queues(
        &mut self,
        bot_id: BotId,
        waiting: Vec<IssueId>,
        in_progress: Vec<IssueId>,
        up_next: Vec<IssueId>,
    ) -> std::io::Result<Sequence> {
        let seq = self.append(StoredEvent::BotSlotQueueUpdated {
            bot_id,
            waiting,
            in_progress,
            up_next,
        })?;
        self.pending_broadcasts.push(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Catalog,
            event: SomadEvent::CatalogUpdated {
                host_id: HostId::from_uuid(Uuid::nil()),
                policy_generation: 0,
                issuer_host_id: None,
                profile_id: None,
                space_id: None,
                layout_revision: None,
                favorites: None,
                spaces: None,
                changed: vec![synapse::somad::PlacementDeltaEntry {
                    target_host_id: HostId::from_uuid(Uuid::nil()),
                    bot_id: Some(bot_id),
                    squad_id: None,
                    placement: synapse::somad::SpacePlacementKind::Standalone,
                    sort_order: 0,
                    collapsed_default: None,
                }],
                host: None,
                bot: None,
                squad: None,
                vault: None,
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(seq)
    }

    /// Persists a bot's `soul.md` content and revision.
    pub fn update_soul_document(
        &mut self,
        bot_id: BotId,
        markdown: String,
        revision: u64,
    ) -> std::io::Result<Sequence> {
        self.append(StoredEvent::SoulDocumentUpdated {
            bot_id,
            markdown,
            revision,
        })
    }

    /// Ensures the unique `(profile_id, lead_bot_id, project_id)` hidden `InternalRoutingThread` exists.
    pub fn ensure_internal_routing_thread(
        &mut self,
        host_id: Uuid,
        profile_id: Uuid,
        project_id: ProjectId,
        lead_bot_id: BotId,
        title: String,
    ) -> std::io::Result<SessionRecord> {
        if let Some(existing) = self.state.sessions.values().find(|s| {
            matches!(
                &s.kind,
                SessionKind::InternalRoutingThread {
                    profile_id: p,
                    project_id: pr,
                    lead_bot_id: lb,
                } if *p == profile_id && *pr == project_id && *lb == lead_bot_id
            )
        }) {
            return Ok(existing.clone());
        }
        let session_id = SessionId::from_uuid(Uuid::new_v5(
            &host_id,
            format!("internal-routing-session:{profile_id}:{lead_bot_id}:{project_id}").as_bytes(),
        ));
        let thread_id = ThreadId::from_uuid(Uuid::new_v5(
            &host_id,
            format!("internal-routing-thread:{profile_id}:{lead_bot_id}:{project_id}").as_bytes(),
        ));
        let rec = SessionRecord {
            session_id,
            thread_id,
            title,
            peer_tainted: false,
            latest_sequence: Sequence(self.state.high_water),
            kind: SessionKind::InternalRoutingThread {
                profile_id,
                project_id,
                lead_bot_id,
            },
        };
        let _ = self.append(StoredEvent::SessionCreated(rec.clone()))?;
        Ok(rec)
    }

    /// Ensures a deterministic standing `Main chat` session exists for `(profile_id, bot_id)`.
    pub fn ensure_bot_main_thread(
        &mut self,
        host_id: Uuid,
        profile_id: Uuid,
        bot_id: BotId,
        label: &str,
    ) -> std::io::Result<SessionRecord> {
        let session_id = SessionId::from_uuid(Uuid::new_v5(
            &host_id,
            format!("main-chat-session:{profile_id}:{bot_id}").as_bytes(),
        ));
        let thread_id = ThreadId::from_uuid(Uuid::new_v5(
            &host_id,
            format!("main-chat-thread:{profile_id}:{bot_id}").as_bytes(),
        ));
        if let Some(existing) = self.state.sessions.get(&thread_id) {
            return Ok(existing.clone());
        }
        let rec = SessionRecord {
            session_id,
            thread_id,
            title: label.to_owned(),
            peer_tainted: false,
            latest_sequence: Sequence(self.state.high_water),
            kind: SessionKind::Standing {
                bot_id: Some(bot_id),
            },
        };
        let _ = self.append(StoredEvent::SessionCreated(rec.clone()))?;
        Ok(rec)
    }

    /// Computes viewer-scoped `squad_intake_revision` over durable intake items visible to `visible_projects`.
    /// Sums item revisions inside the viewer's visible projection so every visible addition/edit
    /// strictly advances the revision while invisible projects leave it completely unchanged (`PS-17`).
    pub fn viewer_squad_intake_revision(
        &self,
        profile_id: Uuid,
        target_host_id: HostId,
        squad_id: SquadId,
        visible_projects: &BTreeSet<ProjectId>,
    ) -> u64 {
        self.state
            .squad_intake_items
            .iter()
            .filter(|i| {
                i.profile_id == profile_id
                    && i.target_host_id == target_host_id
                    && i.squad_id == squad_id
                    && i.project_id
                        .is_none_or(|pid| visible_projects.contains(&pid))
            })
            .fold(0u64, |acc, i| acc.saturating_add(i.revision.max(1)))
    }

    /// Emits a `CatalogUpdated` broadcast without requiring a full rewrite of `Catalog`.
    pub fn push_catalog_broadcast(&mut self, event: SomadEvent) {
        self.pending_broadcasts.push(BroadcastEvent {
            sequence: Sequence(self.state.high_water),
            target_hint: EventTargetHint::Catalog,
            event,
            peer_tainted: false,
            inbox_principal: None,
        });
    }

    /// Returns the durable `BotCapacityRevision` for a worker bot (default `0`).
    pub fn bot_capacity_revision(&self, bot_id: BotId) -> u64 {
        self.state
            .bot_capacity_revisions
            .get(&bot_id.to_string())
            .copied()
            .unwrap_or(0)
    }

    /// Returns the durable `routing_revision` for `(profile_id, lead_bot_id)` (default `0`).
    pub fn routing_revision(&self, profile_id: Uuid, lead_bot_id: BotId) -> u64 {
        self.state
            .routing_revisions
            .get(&format!("{profile_id}:{lead_bot_id}"))
            .copied()
            .unwrap_or(0)
    }

    /// Checks whether a sub-issue's earlier stages and `blocked_by` issues are done/closed.
    pub fn is_issue_unblocked(&self, issue: &IssueRecord) -> bool {
        for blocker_id in &issue.blocked_by {
            if let Some(blocker) = self.state.issues.get(blocker_id)
                && !is_terminal_status(&self.state, blocker.project_id, &blocker.status)
            {
                return false;
            }
        }
        if let (Some(parent_id), Some(stage)) = (issue.parent_id, issue.stage) {
            for sibling in self.state.issues.values() {
                if sibling.parent_id == Some(parent_id)
                    && let Some(sib_stage) = sibling.stage
                    && sib_stage < stage
                    && !is_terminal_status(&self.state, sibling.project_id, &sibling.status)
                {
                    return false;
                }
            }
        }
        true
    }

    /// Builds a `SomadSnapshot` for a given subscription target.
    #[allow(clippy::too_many_lines)]
    pub fn build_snapshot(
        &self,
        target: &SomadSubscriptionTarget,
        hosts: Vec<HostDescriptor>,
        bots: Vec<BotDescriptor>,
        caller_principal: Uuid,
        include_peer_tainted: bool,
    ) -> Result<SomadSnapshot, ErrorCode> {
        match target {
            SomadSubscriptionTarget::Directory => Ok(SomadSnapshot::Directory { hosts, bots }),
            SomadSubscriptionTarget::Workspace { workspace_id } => {
                let workspace = self
                    .state
                    .workspaces
                    .get(workspace_id)
                    .cloned()
                    .ok_or(ErrorCode::NotFound)?;
                let projects = self
                    .state
                    .projects
                    .values()
                    .filter(|p| p.workspace_id == *workspace_id)
                    .cloned()
                    .collect();
                Ok(SomadSnapshot::Workspace {
                    workspace,
                    projects,
                })
            }
            SomadSubscriptionTarget::Project { project_id } => {
                let project = self
                    .state
                    .projects
                    .get(project_id)
                    .cloned()
                    .ok_or(ErrorCode::NotFound)?;
                let workflow = self
                    .state
                    .workflows
                    .get(project_id)
                    .cloned()
                    .unwrap_or_else(|| default_workflow(*project_id));
                let issues = self
                    .state
                    .issues
                    .values()
                    .filter(|i| i.project_id == *project_id)
                    .cloned()
                    .collect();
                Ok(SomadSnapshot::Project {
                    project,
                    workflow,
                    issues,
                })
            }
            SomadSubscriptionTarget::Issue { issue_id } => {
                let issue = self
                    .state
                    .issues
                    .get(issue_id)
                    .cloned()
                    .ok_or(ErrorCode::NotFound)?;
                let comments = self
                    .state
                    .comments
                    .get(issue_id)
                    .cloned()
                    .unwrap_or_default();
                let runs = self
                    .state
                    .runs
                    .values()
                    .filter(|r| r.issue_id == *issue_id)
                    .cloned()
                    .collect();
                Ok(SomadSnapshot::Issue {
                    issue,
                    comments,
                    runs,
                })
            }
            SomadSubscriptionTarget::RunLog { run_id } => {
                let run = self
                    .state
                    .runs
                    .get(run_id)
                    .cloned()
                    .ok_or(ErrorCode::NotFound)?;
                let (lines, evicted_through) = self
                    .state
                    .run_logs
                    .get(run_id)
                    .map(|b| (b.lines.iter().cloned().collect(), b.evicted_through))
                    .unwrap_or_default();
                Ok(SomadSnapshot::RunLog {
                    run,
                    lines,
                    evicted_through,
                })
            }
            SomadSubscriptionTarget::Inbox => {
                let items = self
                    .state
                    .inbox
                    .get(&caller_principal)
                    .map(|m| m.values().cloned().collect())
                    .unwrap_or_default();
                Ok(SomadSnapshot::Inbox { items })
            }
            SomadSubscriptionTarget::Approvals => Ok(SomadSnapshot::Approvals {
                approvals: self.state.approvals.values().cloned().collect(),
            }),
            SomadSubscriptionTarget::Thread { thread_id } => {
                let session = self
                    .state
                    .sessions
                    .get(thread_id)
                    .cloned()
                    .ok_or(ErrorCode::NotFound)?;
                if session.peer_tainted && !include_peer_tainted {
                    return Err(ErrorCode::NotFound);
                }
                let turns = self.state.turns.get(thread_id).cloned().unwrap_or_default();
                Ok(SomadSnapshot::Thread {
                    session,
                    turns,
                    roster: None,
                    scope_summary: None,
                    live_presence: Vec::new(),
                    turn_queue: Vec::new(),
                })
            }
            SomadSubscriptionTarget::Automation { workspace_id } => {
                let squads = self
                    .state
                    .squads
                    .values()
                    .filter(|s| s.workspace_id == *workspace_id)
                    .cloned()
                    .collect();
                let autopilots = self
                    .state
                    .autopilots
                    .values()
                    .filter(|a| a.workspace_id == *workspace_id)
                    .cloned()
                    .collect();
                Ok(SomadSnapshot::Automation { squads, autopilots })
            }
            SomadSubscriptionTarget::PeerHandoffs => Ok(SomadSnapshot::PeerHandoffs {
                handoffs: self.state.peer_handoffs.values().cloned().collect(),
            }),
            SomadSubscriptionTarget::Catalog { .. } => Ok(SomadSnapshot::Catalog {
                catalog_revision: self.state.high_water,
                profile_id: None,
                layout_revision: 0,
                hosts: Vec::new(),
                workspaces: Vec::new(),
                favorites: Vec::new(),
                spaces: Vec::new(),
                squads: Vec::new(),
                bots: Vec::new(),
                vaults: Vec::new(),
            }),
            SomadSubscriptionTarget::BotInspector {
                profile_id,
                target_host_id,
                bot_id,
                selection_generation,
                selection,
            } => Ok(SomadSnapshot::BotInspector {
                snapshot: synapse::somad::BotInspectorSnapshotData {
                    profile_id: *profile_id,
                    target_host_id: *target_host_id,
                    bot_id: *bot_id,
                    bot_role: synapse::somad::BotRoleWire::Worker,
                    direct_chat_allowed: true,
                    selection_generation: *selection_generation,
                    selection: selection.clone(),
                    main_thread_binding: None,
                    active_run_id: None,
                    cost_usage: synapse::somad::InspectorCostUsage {
                        cost_status: synapse::somad::CostStatusWire::Unreported,
                        amount_micros: None,
                        input_tokens: 0,
                        output_tokens: 0,
                    },
                    activity: Vec::new(),
                    up_next: Vec::new(),
                    active_schedules: Vec::new(),
                    delegation_graph: synapse::somad::DelegationGraph::default(),
                    evaluated_epochs: BTreeMap::new(),
                },
            }),
            SomadSubscriptionTarget::RunTrace {
                profile_id,
                target_host_id,
                run_id,
                selection_generation,
                ..
            } => Ok(SomadSnapshot::RunTrace {
                profile_id: *profile_id,
                target_host_id: *target_host_id,
                run_id: *run_id,
                selection_generation: *selection_generation,
                through_run_seq: 0,
                summary: synapse::somad::RunTraceSummary {
                    summary_revision: 0,
                    coverage: synapse::somad::TraceCoverage::Unavailable,
                    otlp_export_coverage: None,
                    status: synapse::somad::TraceRunStatus::Queued,
                    total_ms: None,
                    model_ms: None,
                    tools_ms: None,
                    slowest_step_id: None,
                    step_count: 0,
                    files_changed: None,
                    lines_added: None,
                    lines_removed: None,
                    commands_count: None,
                    tokens_in: None,
                    tokens_out: None,
                    tokens_cached: None,
                    total_tokens: None,
                    cached_percent: None,
                    cost_status: synapse::somad::CostStatusWire::Unreported,
                    cost_usd: None,
                },
                retention: synapse::somad::TraceRetentionInfo {
                    retention_secs: crate::observability::DEFAULT_RETENTION_SECS,
                    max_bytes: crate::observability::DEFAULT_MAX_TRACE_BYTES,
                    retention_generation: 1,
                    expired: false,
                },
                evaluated_epochs: BTreeMap::new(),
            }),
        }
    }

    /// Creates a new issue with monotonic project-scoped `IssueKey`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_issue(
        &mut self,
        project_id: ProjectId,
        title: String,
        description: String,
        priority: IssuePriority,
        parent_id: Option<IssueId>,
        stage: Option<u32>,
        owner_principal: Uuid,
    ) -> Result<(IssueRecord, Sequence), ErrorCode> {
        let project = self
            .state
            .projects
            .get(&project_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        let next_num = self
            .state
            .issue_counters
            .get(&project_id)
            .copied()
            .unwrap_or(0)
            + 1;
        let key_str = format!("{}-{next_num}", project.key_prefix);
        let key = IssueKey::parse(&key_str).map_err(|_| ErrorCode::Malformed)?;
        let initial_status = self
            .state
            .workflows
            .get(&project_id)
            .and_then(|w| w.columns.first())
            .map_or_else(|| "backlog".to_owned(), |c| c.key.clone());
        let issue = IssueRecord {
            issue_id: IssueId::new_v4(),
            key: key.clone(),
            project_id,
            title: title.clone(),
            description,
            status: initial_status,
            priority,
            parent_id,
            stage,
            blocked_by: Vec::new(),
            properties: BTreeMap::new(),
            external_ref: None,
            human_assignees: Vec::new(),
            bot_assignee: None,
            labels: Vec::new(),
            sync_state: synapse::tracker::IssueSyncState::Native,
            source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
            revision: 1,
            updated_at: now_timestamp(),
        };
        let next_seq = Sequence(self.state.high_water + 1);
        let inbox_item = InboxItem {
            issue_id: issue.issue_id,
            issue_key: key,
            title,
            unread: true,
            archived: false,
            subscribed: true,
            snoozed_until: None,
            latest_sequence: next_seq,
        };
        let seq = self
            .append(StoredEvent::Batch(vec![
                StoredEvent::IssueCreated(issue.clone()),
                StoredEvent::InboxUpdated {
                    principal: owner_principal,
                    item: inbox_item.clone(),
                },
            ]))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id,
                issue_id: issue.issue_id,
            },
            event: SomadEvent::IssueUpdated {
                issue: issue.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Inbox,
            event: SomadEvent::InboxUpdated { item: inbox_item },
            peer_tainted: false,
            inbox_principal: Some(owner_principal),
        });
        Ok((issue, seq))
    }

    /// Creates an issue, inbox item, and `CommandRecorded` entry atomically in a single WAL line.
    #[allow(clippy::too_many_arguments)]
    pub fn create_issue_with_command(
        &mut self,
        project_id: ProjectId,
        title: String,
        description: String,
        priority: IssuePriority,
        parent_id: Option<IssueId>,
        stage: Option<u32>,
        owner_principal: Uuid,
        command_id: CommandId,
        request_digest: String,
    ) -> Result<(IssueRecord, Sequence), ErrorCode> {
        self.create_issue_with_command_and_fields(
            project_id,
            title,
            description,
            priority,
            parent_id,
            stage,
            Vec::new(),
            Vec::new(),
            None,
            owner_principal,
            command_id,
            request_digest,
        )
    }

    /// Creates an issue with full tracker fields, inbox item, and `CommandRecorded` atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn create_issue_with_command_and_fields(
        &mut self,
        project_id: ProjectId,
        title: String,
        description: String,
        priority: IssuePriority,
        parent_id: Option<IssueId>,
        stage: Option<u32>,
        labels: Vec<String>,
        human_assignees: Vec<synapse::ids::PersonId>,
        bot_assignee: Option<BotId>,
        owner_principal: Uuid,
        command_id: CommandId,
        request_digest: String,
    ) -> Result<(IssueRecord, Sequence), ErrorCode> {
        let project = self
            .state
            .projects
            .get(&project_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        let next_num = self
            .state
            .issue_counters
            .get(&project_id)
            .copied()
            .unwrap_or(0)
            + 1;
        let key_str = format!("{}-{next_num}", project.key_prefix);
        let key = IssueKey::parse(&key_str).map_err(|_| ErrorCode::Malformed)?;
        let initial_status = self
            .state
            .workflows
            .get(&project_id)
            .and_then(|w| w.columns.first())
            .map_or_else(|| "backlog".to_owned(), |c| c.key.clone());
        let issue = IssueRecord {
            issue_id: IssueId::new_v4(),
            key: key.clone(),
            project_id,
            title: title.clone(),
            description,
            status: initial_status,
            priority,
            parent_id,
            stage,
            blocked_by: Vec::new(),
            properties: BTreeMap::new(),
            external_ref: None,
            human_assignees,
            bot_assignee,
            labels,
            sync_state: synapse::tracker::IssueSyncState::Native,
            source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
            revision: 1,
            updated_at: now_timestamp(),
        };
        let next_seq = Sequence(self.state.high_water + 1);
        let inbox_item = InboxItem {
            issue_id: issue.issue_id,
            issue_key: key,
            title,
            unread: true,
            archived: false,
            subscribed: true,
            snoozed_until: None,
            latest_sequence: next_seq,
        };
        let response = SomadResponse::Issue {
            issue: issue.clone(),
        };
        let seq = self
            .append(StoredEvent::Batch(vec![
                StoredEvent::IssueCreated(issue.clone()),
                StoredEvent::InboxUpdated {
                    principal: owner_principal,
                    item: inbox_item.clone(),
                },
                StoredEvent::CommandRecorded {
                    principal: owner_principal,
                    command_id: command_id.as_uuid(),
                    request_digest,
                    response,
                },
            ]))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id,
                issue_id: issue.issue_id,
            },
            event: SomadEvent::IssueUpdated {
                issue: issue.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Inbox,
            event: SomadEvent::InboxUpdated { item: inbox_item },
            peer_tainted: false,
            inbox_principal: Some(owner_principal),
        });
        Ok((issue, seq))
    }

    /// Previews a workflow transition.
    pub fn preview_transition(
        &self,
        issue_id: IssueId,
        to_status: &str,
    ) -> Result<TransitionPreview, ErrorCode> {
        let issue = self
            .state
            .issues
            .get(&issue_id)
            .ok_or(ErrorCode::NotFound)?;
        let wf = self
            .state
            .workflows
            .get(&issue.project_id)
            .ok_or(ErrorCode::NotFound)?;
        let target_col = wf
            .columns
            .iter()
            .find(|c| c.key == to_status)
            .ok_or(ErrorCode::Malformed)?;
        if let Some(current_col) = wf.columns.iter().find(|c| c.key == issue.status)
            && !current_col.allowed_next.is_empty()
            && !current_col.allowed_next.iter().any(|k| k == to_status)
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(TransitionPreview {
            issue_id,
            from_status: issue.status.clone(),
            to_status: to_status.to_owned(),
            starts_run: target_col.starts_run_on_enter,
            handoff_bot: target_col.handoff_bot,
        })
    }

    /// Atomic transition with optional `CommandRecorded` and auto-queued `RunUpdated` in a single WAL line.
    #[allow(clippy::too_many_arguments)]
    pub fn transition_issue_with_command(
        &mut self,
        issue_id: IssueId,
        base_revision: u64,
        to_status: &str,
        command: Option<(Uuid, CommandId, String)>,
    ) -> Result<(IssueRecord, Option<BotId>, Sequence), ErrorCode> {
        self.transition_issue_with_command_and_host(
            issue_id,
            base_revision,
            to_status,
            command,
            None,
        )
        .map(|(i, r, s)| (i, r.map(|run| run.bot_id), s))
    }

    /// Atomic transition committing `[IssueUpdated, RunUpdated?, CommandRecorded?]` in one WAL line.
    #[allow(clippy::too_many_arguments)]
    pub fn transition_issue_with_command_and_host(
        &mut self,
        issue_id: IssueId,
        base_revision: u64,
        to_status: &str,
        command: Option<(Uuid, CommandId, String)>,
        auto_run_host_id: Option<HostId>,
    ) -> Result<(IssueRecord, Option<TaskRunRecord>, Sequence), ErrorCode> {
        let preview = self.preview_transition(issue_id, to_status)?;
        let mut issue = self
            .state
            .issues
            .get(&issue_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        if issue.revision != base_revision {
            return Err(ErrorCode::RevisionConflict);
        }
        to_status.clone_into(&mut issue.status);
        issue.revision += 1;
        issue.updated_at = now_timestamp();
        let auto_run_bot = if preview.starts_run && self.is_issue_unblocked(&issue) {
            preview.handoff_bot
        } else {
            None
        };
        let auto_run = match (auto_run_bot, auto_run_host_id) {
            (Some(bot_id), Some(host_id)) => Some(TaskRunRecord {
                run_id: RunId::new_v4(),
                issue_id,
                bot_id,
                host_id,
                state: RunState::Queued,
                started_at: now_timestamp(),
                finished_at: None,
                latest_run_seq: 0,
            }),
            _ => None,
        };
        let mut batch = vec![StoredEvent::IssueUpdated(issue.clone())];
        if let Some(ref run) = auto_run {
            batch.push(StoredEvent::RunUpdated(run.clone()));
        }
        if let Some((principal, command_id, request_digest)) = command {
            batch.push(StoredEvent::CommandRecorded {
                principal,
                command_id: command_id.as_uuid(),
                request_digest,
                response: SomadResponse::Issue {
                    issue: issue.clone(),
                },
            });
        }
        let span = if auto_run.is_some() { 2 } else { 1 };
        let seq = self
            .append_with_span(StoredEvent::Batch(batch), span)
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id: issue.project_id,
                issue_id: issue.issue_id,
            },
            event: SomadEvent::IssueUpdated {
                issue: issue.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        if let Some(ref run) = auto_run {
            let run_seq = Sequence(seq.0 + 1);
            self.record_broadcast(BroadcastEvent {
                sequence: run_seq,
                target_hint: EventTargetHint::Issue {
                    project_id: issue.project_id,
                    issue_id: issue.issue_id,
                },
                event: SomadEvent::RunUpdated { run: run.clone() },
                peer_tainted: false,
                inbox_principal: None,
            });
        }
        Ok((issue, auto_run, seq))
    }

    /// Transitions an issue with `base_revision` optimistic concurrency check.
    pub fn transition_issue(
        &mut self,
        issue_id: IssueId,
        base_revision: u64,
        to_status: &str,
    ) -> Result<(IssueRecord, Option<BotId>, Sequence), ErrorCode> {
        self.transition_issue_with_command(issue_id, base_revision, to_status, None)
    }

    /// Adds a threaded comment atomically with `CommandRecorded`, then fans out
    /// distinct monotonic `PersonMentioned` / `InboxUpdated` events for `@<slug>`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_comment_with_command(
        &mut self,
        issue_id: IssueId,
        parent_comment_id: Option<ItemId>,
        origin: Origin,
        body: &str,
        actions: Vec<ReplyAction>,
        visibility: synapse::tracker::CommentVisibility,
        humans_by_slug: &BTreeMap<String, Uuid>,
        command: Option<(Uuid, CommandId, String)>,
    ) -> Result<(IssueComment, Sequence), ErrorCode> {
        self.add_comment_with_command_and_meta(
            issue_id,
            parent_comment_id,
            origin,
            body,
            actions,
            visibility,
            None,
            synapse::tracker::IssueSyncState::Native,
            humans_by_slug,
            command,
        )
    }

    /// Adds a threaded comment persisting external ID and sync state atomically in the WAL.
    #[allow(clippy::too_many_arguments)]
    pub fn add_comment_with_command_and_meta(
        &mut self,
        issue_id: IssueId,
        parent_comment_id: Option<ItemId>,
        origin: Origin,
        body: &str,
        actions: Vec<ReplyAction>,
        visibility: synapse::tracker::CommentVisibility,
        external_comment_id: Option<String>,
        sync_state: synapse::tracker::IssueSyncState,
        humans_by_slug: &BTreeMap<String, Uuid>,
        command: Option<(Uuid, CommandId, String)>,
    ) -> Result<(IssueComment, Sequence), ErrorCode> {
        self.add_comment_with_command_and_extras(
            issue_id,
            parent_comment_id,
            origin,
            body,
            actions,
            visibility,
            external_comment_id,
            sync_state,
            humans_by_slug,
            command,
            |_| Vec::new(),
        )
    }

    /// Adds a threaded comment with extra WAL events committed atomically in the same batch.
    #[allow(clippy::too_many_arguments)]
    pub fn add_comment_with_command_and_extras(
        &mut self,
        issue_id: IssueId,
        parent_comment_id: Option<ItemId>,
        origin: Origin,
        body: &str,
        actions: Vec<ReplyAction>,
        visibility: synapse::tracker::CommentVisibility,
        external_comment_id: Option<String>,
        sync_state: synapse::tracker::IssueSyncState,
        humans_by_slug: &BTreeMap<String, Uuid>,
        command: Option<(Uuid, CommandId, String)>,
        build_extras: impl FnOnce(ItemId) -> Vec<StoredEvent>,
    ) -> Result<(IssueComment, Sequence), ErrorCode> {
        let issue = self
            .state
            .issues
            .get(&issue_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        let comment = IssueComment {
            comment_id: ItemId::new_v4(),
            issue_id,
            parent_comment_id,
            origin,
            body: body.to_owned(),
            actions,
            external_comment_id,
            visibility,
            sync_state,
            source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
            created_at: now_timestamp(),
        };
        let next_seq = Sequence(self.state.high_water + 1);
        let mut batch = vec![StoredEvent::CommentAdded(comment.clone())];
        let mut mentioned_items: Vec<(Uuid, InboxItem, Sequence, Sequence)> = Vec::new();
        let mut offset = 1u64;
        for slug in extract_mentions(body) {
            if let Some(&person_uuid) = humans_by_slug.get(&slug) {
                let mention_seq = Sequence(next_seq.0 + offset);
                offset += 1;
                let inbox_seq = Sequence(next_seq.0 + offset);
                offset += 1;
                let item = InboxItem {
                    issue_id,
                    issue_key: issue.key.clone(),
                    title: issue.title.clone(),
                    unread: true,
                    archived: false,
                    subscribed: true,
                    snoozed_until: None,
                    latest_sequence: inbox_seq,
                };
                batch.push(StoredEvent::ActivityAdded(ActivityEntry {
                    sequence: mention_seq,
                    origin: comment.origin.clone(),
                    action: "mention".to_owned(),
                    summary: format!("@{slug} on {}", issue.key),
                    timestamp: now_timestamp(),
                }));
                batch.push(StoredEvent::InboxUpdated {
                    principal: person_uuid,
                    item: item.clone(),
                });
                mentioned_items.push((person_uuid, item, mention_seq, inbox_seq));
            }
        }
        if let Some((principal, command_id, request_digest)) = command {
            batch.push(StoredEvent::CommandRecorded {
                principal,
                command_id: command_id.as_uuid(),
                request_digest,
                response: SomadResponse::Comment {
                    comment: comment.clone(),
                },
            });
        }
        batch.extend(build_extras(comment.comment_id));
        let seq = self
            .append_with_span(StoredEvent::Batch(batch), offset)
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id: issue.project_id,
                issue_id,
            },
            event: SomadEvent::CommentAdded {
                comment: comment.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        for (person_uuid, item, mention_seq, inbox_seq) in mentioned_items {
            self.record_broadcast(BroadcastEvent {
                sequence: mention_seq,
                target_hint: EventTargetHint::Inbox,
                event: SomadEvent::PersonMentioned {
                    person_id: PersonId::from_uuid(person_uuid),
                    issue_id,
                    sequence: mention_seq,
                },
                peer_tainted: false,
                inbox_principal: Some(person_uuid),
            });
            self.record_broadcast(BroadcastEvent {
                sequence: inbox_seq,
                target_hint: EventTargetHint::Inbox,
                event: SomadEvent::InboxUpdated { item },
                peer_tainted: false,
                inbox_principal: Some(person_uuid),
            });
        }
        Ok((comment, seq))
    }

    /// Applies an inbox mutation honoring `through_sequence` read semantics.
    pub fn apply_inbox_mutation(
        &mut self,
        principal: Uuid,
        mutation: InboxMutation,
    ) -> Result<InboxItem, ErrorCode> {
        let issue_id = match &mutation {
            InboxMutation::MarkRead { issue_id, .. }
            | InboxMutation::MarkUnread { issue_id }
            | InboxMutation::Archive { issue_id }
            | InboxMutation::Snooze { issue_id, .. }
            | InboxMutation::SetSubscribed { issue_id, .. } => *issue_id,
        };
        let mut item = self
            .state
            .inbox
            .get(&principal)
            .and_then(|m| m.get(&issue_id))
            .cloned()
            .or_else(|| {
                let issue = self.state.issues.get(&issue_id)?;
                Some(InboxItem {
                    issue_id,
                    issue_key: issue.key.clone(),
                    title: issue.title.clone(),
                    unread: false,
                    archived: false,
                    subscribed: true,
                    snoozed_until: None,
                    latest_sequence: Sequence(self.state.high_water),
                })
            })
            .ok_or(ErrorCode::NotFound)?;

        match mutation {
            InboxMutation::MarkRead {
                through_sequence, ..
            } => {
                // Only clear `unread` iff `latest_sequence <= through_sequence`.
                if item.latest_sequence <= through_sequence {
                    item.unread = false;
                }
            }
            InboxMutation::MarkUnread { .. } => item.unread = true,
            InboxMutation::Archive { .. } => item.archived = true,
            InboxMutation::Snooze { until, .. } => item.snoozed_until = Some(until),
            InboxMutation::SetSubscribed { subscribed, .. } => item.subscribed = subscribed,
        }
        let seq = self
            .append(StoredEvent::InboxUpdated {
                principal,
                item: item.clone(),
            })
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Inbox,
            event: SomadEvent::InboxUpdated { item: item.clone() },
            peer_tainted: false,
            inbox_principal: Some(principal),
        });
        Ok(item)
    }

    /// Creates a new `TaskRunRecord` in `Queued` state and records `CommandRecorded` atomically
    /// in a single WAL line so concurrent retries return the exact same `run_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_run_with_command(
        &mut self,
        issue_id: IssueId,
        bot_id: BotId,
        host_id: HostId,
        principal: Uuid,
        command_id: CommandId,
        request_digest: String,
    ) -> Result<(TaskRunRecord, Sequence), ErrorCode> {
        let project_id = self
            .state
            .issues
            .get(&issue_id)
            .ok_or(ErrorCode::NotFound)?
            .project_id;
        let run = TaskRunRecord {
            run_id: RunId::new_v4(),
            issue_id,
            bot_id,
            host_id,
            state: RunState::Queued,
            started_at: now_timestamp(),
            finished_at: None,
            latest_run_seq: 0,
        };
        let response = SomadResponse::Run { run: run.clone() };
        let seq = self
            .append(StoredEvent::Batch(vec![
                StoredEvent::RunUpdated(run.clone()),
                StoredEvent::CommandRecorded {
                    principal,
                    command_id: command_id.as_uuid(),
                    request_digest,
                    response,
                },
            ]))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id,
                issue_id,
            },
            event: SomadEvent::RunUpdated { run: run.clone() },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok((run, seq))
    }

    /// Creates a new `TaskRunRecord` in `Queued` state.
    pub fn start_run(
        &mut self,
        issue_id: IssueId,
        bot_id: BotId,
        host_id: HostId,
    ) -> Result<(TaskRunRecord, Sequence), ErrorCode> {
        let project_id = self
            .state
            .issues
            .get(&issue_id)
            .ok_or(ErrorCode::NotFound)?
            .project_id;
        let run = TaskRunRecord {
            run_id: RunId::new_v4(),
            issue_id,
            bot_id,
            host_id,
            state: RunState::Queued,
            started_at: now_timestamp(),
            finished_at: None,
            latest_run_seq: 0,
        };
        let seq = self
            .append(StoredEvent::RunUpdated(run.clone()))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id,
                issue_id,
            },
            event: SomadEvent::RunUpdated { run: run.clone() },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok((run, seq))
    }

    /// Appends a dense sequenced run log line (`run_seq: 1..`).
    pub fn append_run_log(
        &mut self,
        run_id: RunId,
        stream: &str,
        text: String,
    ) -> Result<RunLogLine, ErrorCode> {
        if !self.state.runs.contains_key(&run_id) {
            return Err(ErrorCode::NotFound);
        }
        let next_seq = self
            .state
            .run_logs
            .get(&run_id)
            .map_or(1, |b| b.latest_run_seq + 1);
        let line = RunLogLine {
            run_id,
            run_seq: next_seq,
            stream: stream.to_owned(),
            text,
            timestamp: now_timestamp(),
        };
        let seq = self
            .append(StoredEvent::RunLogAppended(line.clone()))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::RunLog(run_id),
            event: SomadEvent::RunLogAppended { line: line.clone() },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(line)
    }

    /// Updates a run's lifecycle state and optionally refreshes its cached `CommandRecorded` result atomically.
    pub fn finish_run_with_command(
        &mut self,
        run_id: RunId,
        state: RunState,
        command: Option<(Uuid, CommandId, String)>,
    ) -> Result<TaskRunRecord, ErrorCode> {
        let mut run = self
            .state
            .runs
            .get(&run_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        // Enforce terminal RunState monotonicity so completion vs CancelRun races never overwrite.
        if matches!(
            run.state,
            RunState::Succeeded | RunState::Failed | RunState::Cancelled
        ) {
            if let Some((principal, command_id, request_digest)) = command {
                let _ = self.record_command(
                    principal,
                    command_id,
                    request_digest,
                    SomadResponse::Run { run: run.clone() },
                );
            }
            return Ok(run);
        }
        run.state = state;
        if matches!(
            state,
            RunState::Succeeded | RunState::Failed | RunState::Cancelled
        ) {
            run.finished_at = Some(now_timestamp());
            let has_other_active_run = self.state.runs.values().any(|r| {
                r.run_id != run_id
                    && r.bot_id == run.bot_id
                    && r.issue_id == run.issue_id
                    && matches!(r.state, RunState::Queued | RunState::Running)
            });
            let bk = run.bot_id.to_string();
            if !has_other_active_run
                && let Some(ip_list) = self.state.bot_in_progress_queue.get(&bk)
                && ip_list.contains(&run.issue_id)
            {
                let mut new_ip = ip_list.clone();
                new_ip.retain(|id| *id != run.issue_id);
                let w = self
                    .state
                    .bot_waiting_queue
                    .get(&bk)
                    .cloned()
                    .unwrap_or_default();
                let u = self
                    .state
                    .bot_up_next_queue
                    .get(&bk)
                    .cloned()
                    .unwrap_or_default();
                let _ = self.update_bot_slot_queues(run.bot_id, w, new_ip, u);
            }
        }
        let project_id = self
            .state
            .issues
            .get(&run.issue_id)
            .map(|i| i.project_id)
            .ok_or(ErrorCode::NotFound)?;
        let event = if let Some((principal, command_id, request_digest)) = command {
            StoredEvent::Batch(vec![
                StoredEvent::RunUpdated(run.clone()),
                StoredEvent::CommandRecorded {
                    principal,
                    command_id: command_id.as_uuid(),
                    request_digest,
                    response: SomadResponse::Run { run: run.clone() },
                },
            ])
        } else {
            StoredEvent::RunUpdated(run.clone())
        };
        let seq = self.append(event).map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id,
                issue_id: run.issue_id,
            },
            event: SomadEvent::RunUpdated { run: run.clone() },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(run)
    }

    /// Updates a run's lifecycle state.
    pub fn finish_run(
        &mut self,
        run_id: RunId,
        state: RunState,
    ) -> Result<TaskRunRecord, ErrorCode> {
        self.finish_run_with_command(run_id, state, None)
    }

    /// Merges durable key/value properties onto an existing issue.
    pub fn set_issue_properties(
        &mut self,
        issue_id: IssueId,
        updates: BTreeMap<String, String>,
    ) -> Result<IssueRecord, ErrorCode> {
        let mut issue = self
            .state
            .issues
            .get(&issue_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        for (k, v) in updates {
            issue.properties.insert(k, v);
        }
        issue.revision += 1;
        issue.updated_at = now_timestamp();
        let seq = self
            .append(StoredEvent::IssueUpdated(issue.clone()))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id: issue.project_id,
                issue_id: issue.issue_id,
            },
            event: SomadEvent::IssueUpdated {
                issue: issue.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(issue)
    }

    /// Returns the persisted harness session binding for `(scope_id, bot_id)`.
    pub fn get_harness_session(
        &self,
        scope_id: &str,
        bot_id: BotId,
    ) -> Option<crate::harness::HarnessSessionBinding> {
        let key = format!("{scope_id}:{bot_id}");
        self.state.harness_sessions.get(&key).cloned()
    }

    /// Transitions a `Queued` run to `Running` durably before dispatching side effects.
    /// Returns `Ok(None)` if the run is already terminal (e.g. cancelled before start).
    pub fn mark_run_running(&mut self, run_id: RunId) -> Result<Option<TaskRunRecord>, ErrorCode> {
        let mut run = self
            .state
            .runs
            .get(&run_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        if matches!(
            run.state,
            RunState::Succeeded | RunState::Failed | RunState::Cancelled
        ) {
            return Ok(None);
        }
        if run.state == RunState::Running {
            return Ok(Some(run));
        }
        run.state = RunState::Running;
        let project_id = self
            .state
            .issues
            .get(&run.issue_id)
            .map(|i| i.project_id)
            .ok_or(ErrorCode::NotFound)?;
        let seq = self
            .append(StoredEvent::RunUpdated(run.clone()))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Issue {
                project_id,
                issue_id: run.issue_id,
            },
            event: SomadEvent::RunUpdated { run: run.clone() },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(Some(run))
    }

    /// Persists a harness session binding durably.
    pub fn bind_harness_session(
        &mut self,
        scope_id: &str,
        bot_id: BotId,
        binding: crate::harness::HarnessSessionBinding,
    ) -> Result<(), ErrorCode> {
        let key = format!("{scope_id}:{bot_id}");
        self.append(StoredEvent::HarnessSessionBound { key, binding })
            .map_err(|_| ErrorCode::Internal)?;
        Ok(())
    }

    /// Commits a chat turn atomically with an optional `CommandRecorded` receipt.
    pub fn commit_turn_with_command(
        &mut self,
        thread_id: ThreadId,
        origin: Origin,
        text: String,
        peer_tainted: bool,
        command: Option<(Uuid, CommandId, String)>,
    ) -> Result<(TurnRecord, Sequence), ErrorCode> {
        self.commit_turn_with_ids(
            thread_id,
            TurnId::new_v4(),
            ItemId::new_v4(),
            origin,
            text,
            peer_tainted,
            command,
        )
    }

    /// Commits a chat turn using caller-supplied `turn_id` and `item_id` so streamed
    /// `TurnDeltaFrame` buffers match the committed turn record exactly.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_turn_with_ids(
        &mut self,
        thread_id: ThreadId,
        turn_id: TurnId,
        item_id: ItemId,
        origin: Origin,
        text: String,
        peer_tainted: bool,
        command: Option<(Uuid, CommandId, String)>,
    ) -> Result<(TurnRecord, Sequence), ErrorCode> {
        if !self.state.sessions.contains_key(&thread_id) {
            return Err(ErrorCode::NotFound);
        }
        let next_seq = Sequence(self.state.high_water + 1);
        let turn = TurnRecord {
            turn_id,
            thread_id,
            item_id,
            origin: origin.clone(),
            text: text.clone(),
            sequence: next_seq,
            created_at: now_timestamp(),
            roster_revision: None,
            conf_audience: BTreeSet::new(),
            mentions: Vec::new(),
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: None,
            sender_device_id: None,
        };
        let event = if let Some((principal, command_id, request_digest)) = command {
            StoredEvent::Batch(vec![
                StoredEvent::TurnCommitted {
                    turn: turn.clone(),
                    peer_tainted,
                },
                StoredEvent::CommandRecorded {
                    principal,
                    command_id: command_id.as_uuid(),
                    request_digest,
                    response: SomadResponse::ChatAccepted {
                        turn_id,
                        sequence: next_seq,
                    },
                },
            ])
        } else {
            StoredEvent::TurnCommitted {
                turn: turn.clone(),
                peer_tainted,
            }
        };
        let seq = self.append(event).map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Thread(thread_id),
            event: SomadEvent::TurnCommitted {
                thread_id,
                turn_id,
                item_id,
                origin,
                text,
                roster_revision: None,
                conf_audience: BTreeSet::new(),
                mentions: Vec::new(),
                reply_to_turn_id: None,
                dispatch_override: None,
                sender_host_id: None,
                sender_device_id: None,
            },
            peer_tainted,
            inbox_principal: None,
        });
        Ok((turn, seq))
    }

    /// Appends a single durable room event with its own strictly monotonic `Sequence(u64)`.
    pub fn append_room_event(
        &mut self,
        thread_id: ThreadId,
        stored: StoredEvent,
        event: SomadEvent,
    ) -> Result<Sequence, ErrorCode> {
        let seq = self.append(stored).map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Thread(thread_id),
            event,
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(seq)
    }

    /// Creates a durable `SessionKind::GroupRoom` and records the caller's command receipt.
    pub fn create_group_room(
        &mut self,
        session: SessionRecord,
        command: Option<(Uuid, CommandId, String, SomadResponse)>,
    ) -> Result<(SessionRecord, Sequence), ErrorCode> {
        let mut events = vec![StoredEvent::SessionCreated(session.clone())];
        if let Some((principal, command_id, request_digest, response)) = command {
            events.push(StoredEvent::CommandRecorded {
                principal,
                command_id: command_id.as_uuid(),
                request_digest,
                response,
            });
        }
        let seq = self
            .append(StoredEvent::Batch(events))
            .map_err(|_| ErrorCode::Internal)?;
        if let SessionKind::GroupRoom {
            settings_revision,
            trigger_mode,
            lead_bot_id,
            history_visibility,
            archived,
            ..
        } = &session.kind
        {
            self.record_broadcast(BroadcastEvent {
                sequence: seq,
                target_hint: EventTargetHint::Thread(session.thread_id),
                event: SomadEvent::GroupRoomUpdated {
                    session: session.clone(),
                    settings_revision: *settings_revision,
                    trigger_mode: *trigger_mode,
                    lead_bot_id: *lead_bot_id,
                    history_visibility: *history_visibility,
                    archived: *archived,
                },
                peer_tainted: false,
                inbox_principal: None,
            });
        }
        Ok((session, seq))
    }

    /// Persists an updated `GroupRoom` session atomically with a broadcast event and command receipt.
    pub fn update_group_room_session(
        &mut self,
        session: SessionRecord,
        event: SomadEvent,
        command: Option<(Uuid, CommandId, String, SomadResponse)>,
    ) -> Result<Sequence, ErrorCode> {
        let thread_id = session.thread_id;
        let mut events = vec![StoredEvent::SessionUpdated(session)];
        if let Some((principal, command_id, request_digest, response)) = command {
            events.push(StoredEvent::CommandRecorded {
                principal,
                command_id: command_id.as_uuid(),
                request_digest,
                response,
            });
        }
        let seq = self
            .append(StoredEvent::Batch(events))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Thread(thread_id),
            event,
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(seq)
    }

    /// Commits a `GroupRoom` turn with full audience and attribution metadata (`INV-PAIR-03`).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_group_room_turn_with_ids(
        &mut self,
        thread_id: ThreadId,
        turn_id: TurnId,
        item_id: ItemId,
        origin: Origin,
        text: String,
        peer_tainted: bool,
        roster_revision: u64,
        conf_audience: BTreeSet<String>,
        mentions: Vec<synapse::somad::RoomMention>,
        reply_to_turn_id: Option<TurnId>,
        dispatch_override: Option<synapse::somad::DispatchOverrideWire>,
        sender_host_id: Option<HostId>,
        sender_device_id: Option<String>,
        command: Option<(Uuid, CommandId, String)>,
    ) -> Result<(TurnRecord, Sequence), ErrorCode> {
        self.commit_group_room_turn_with_events(
            thread_id,
            turn_id,
            item_id,
            origin,
            text,
            peer_tainted,
            roster_revision,
            conf_audience,
            mentions,
            reply_to_turn_id,
            dispatch_override,
            sender_host_id,
            sender_device_id,
            command,
            Vec::new(),
        )
    }

    /// Commits a `GroupRoom` turn, its optional idempotency receipt, and any companion room events
    /// as ONE atomic, synced WAL line with strictly increasing durable sequence numbers (`INV-PAIR-05`).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_group_room_turn_with_events(
        &mut self,
        thread_id: ThreadId,
        turn_id: TurnId,
        item_id: ItemId,
        origin: Origin,
        text: String,
        peer_tainted: bool,
        roster_revision: u64,
        conf_audience: BTreeSet<String>,
        mentions: Vec<synapse::somad::RoomMention>,
        reply_to_turn_id: Option<TurnId>,
        dispatch_override: Option<synapse::somad::DispatchOverrideWire>,
        sender_host_id: Option<HostId>,
        sender_device_id: Option<String>,
        command: Option<(Uuid, CommandId, String)>,
        extra_events: Vec<(StoredEvent, SomadEvent)>,
    ) -> Result<(TurnRecord, Sequence), ErrorCode> {
        if !self.state.sessions.contains_key(&thread_id) {
            return Err(ErrorCode::NotFound);
        }
        let next_seq = Sequence(self.state.high_water + 1);
        let turn = TurnRecord {
            turn_id,
            thread_id,
            item_id,
            origin: origin.clone(),
            text: text.clone(),
            sequence: next_seq,
            created_at: now_timestamp(),
            roster_revision: Some(roster_revision),
            conf_audience: conf_audience.clone(),
            mentions: mentions.clone(),
            reply_to_turn_id,
            dispatch_override,
            sender_host_id,
            sender_device_id: sender_device_id.clone(),
        };
        let extra_stored: Vec<StoredEvent> = extra_events.iter().map(|(s, _)| s.clone()).collect();
        let extra_wire: Vec<SomadEvent> = extra_events.into_iter().map(|(_, w)| w).collect();
        let span = 1 + extra_wire.len() as u64;
        let event = if command.is_none() && extra_stored.is_empty() {
            StoredEvent::TurnCommitted {
                turn: turn.clone(),
                peer_tainted,
            }
        } else {
            let mut batch = Vec::with_capacity(2 + extra_stored.len());
            batch.push(StoredEvent::TurnCommitted {
                turn: turn.clone(),
                peer_tainted,
            });
            if let Some((principal, command_id, request_digest)) = command {
                batch.push(StoredEvent::CommandRecorded {
                    principal,
                    command_id: command_id.as_uuid(),
                    request_digest,
                    response: SomadResponse::ChatAccepted {
                        turn_id,
                        sequence: next_seq,
                    },
                });
            }
            batch.extend(extra_stored);
            StoredEvent::Batch(batch)
        };
        let seq = self
            .append_with_span(event, span)
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Thread(thread_id),
            event: SomadEvent::TurnCommitted {
                thread_id,
                turn_id,
                item_id,
                origin,
                text,
                roster_revision: Some(roster_revision),
                conf_audience,
                mentions,
                reply_to_turn_id,
                dispatch_override,
                sender_host_id,
                sender_device_id,
            },
            peer_tainted,
            inbox_principal: None,
        });
        for (idx, wire_event) in extra_wire.into_iter().enumerate() {
            self.record_broadcast(BroadcastEvent {
                sequence: Sequence(seq.0 + 1 + idx as u64),
                target_hint: EventTargetHint::Thread(thread_id),
                event: wire_event,
                peer_tainted: false,
                inbox_principal: None,
            });
        }
        Ok((turn, seq))
    }

    /// Creates a pending approval and persists its `ApprovalMeta` atomically in one WAL line.
    pub fn create_approval(
        &mut self,
        record: ApprovalRecord,
        meta: ApprovalMeta,
    ) -> Result<(ApprovalRecord, Sequence), ErrorCode> {
        let seq = self
            .append(StoredEvent::Batch(vec![
                StoredEvent::ApprovalUpdated(record.clone()),
                StoredEvent::ApprovalMetaRecorded {
                    approval_id: record.approval_id,
                    meta,
                },
            ]))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Approvals,
            event: SomadEvent::ApprovalUpdated {
                approval: record.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok((record, seq))
    }

    /// Finds an existing approval matching `payload_sha256` and `policy_generation`.
    pub fn find_approval_by_payload(
        &self,
        payload_sha256: &str,
        policy_generation: u64,
    ) -> Option<ApprovalRecord> {
        for (aid, meta) in &self.state.approval_meta {
            if meta.payload_sha256 == payload_sha256
                && meta.policy_generation == policy_generation
                && let Some(rec) = self.state.approvals.get(aid)
            {
                return Some(rec.clone());
            }
        }
        None
    }

    /// Returns the durably persisted `(hops, ancestors)` for `issue_id`.
    pub fn issue_hop_state(&self, issue_id: IssueId) -> (u8, Vec<Uuid>) {
        let key = issue_id.to_string();
        let hops = self.state.issue_hops.get(&key).copied().unwrap_or(0);
        let ancestors = self
            .state
            .issue_ancestors
            .get(&key)
            .cloned()
            .unwrap_or_default();
        (hops, ancestors)
    }

    /// Persists the updated `(hops, ancestors)` for `issue_id`.
    pub fn record_issue_hop_state(
        &mut self,
        issue_id: IssueId,
        hops: u8,
        ancestors: Vec<Uuid>,
    ) -> std::io::Result<Sequence> {
        self.append(StoredEvent::IssueHopRecorded {
            issue_id,
            hops,
            ancestors,
        })
    }

    /// Atomically commits approval decision, optional released `TaskRunRecord`, and
    /// `CommandRecorded` receipt in a single WAL line so a crash can never lose approved work.
    #[allow(clippy::too_many_arguments)]
    /// Marks a still-pending approval as `Expired` durably and broadcasts `ApprovalUpdated`.
    pub fn expire_approval(
        &mut self,
        approval_id: ApprovalId,
    ) -> Result<Option<ApprovalRecord>, ErrorCode> {
        let Some(mut appr) = self.state.approvals.get(&approval_id).cloned() else {
            return Ok(None);
        };
        if appr.state != ApprovalState::Pending {
            return Ok(Some(appr));
        }
        appr.state = ApprovalState::Expired;
        appr.revision += 1;
        let seq = self
            .append(StoredEvent::ApprovalUpdated(appr.clone()))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Approvals,
            event: SomadEvent::ApprovalUpdated {
                approval: appr.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(Some(appr))
    }

    #[allow(clippy::too_many_lines)]
    pub fn decide_approval_with_command_and_run(
        &mut self,
        approval_id: ApprovalId,
        base_revision: u64,
        decision: ApprovalDecision,
        host_id: HostId,
        held_run: Option<HeldRun>,
        decide_command: (Uuid, CommandId, String),
    ) -> Result<(ApprovalRecord, Option<(TaskRunRecord, HeldRun)>), ErrorCode> {
        let mut appr = self
            .state
            .approvals
            .get(&approval_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        if appr.revision != base_revision || appr.state != ApprovalState::Pending {
            return Err(ErrorCode::RevisionConflict);
        }
        if let Ok(exp_ts) = crate::fs_util::parse_rfc3339_unix_secs(appr.expires_at.as_str())
            && crate::fs_util::now_unix_secs() >= exp_ts
        {
            appr.state = ApprovalState::Expired;
            appr.revision += 1;
            let seq = self
                .append(StoredEvent::ApprovalUpdated(appr.clone()))
                .map_err(|_| ErrorCode::Internal)?;
            self.record_broadcast(BroadcastEvent {
                sequence: seq,
                target_hint: EventTargetHint::Approvals,
                event: SomadEvent::ApprovalUpdated {
                    approval: appr.clone(),
                },
                peer_tainted: false,
                inbox_principal: None,
            });
            return Err(ErrorCode::RevisionConflict);
        }
        appr.state = match decision {
            ApprovalDecision::Approve => ApprovalState::Approved,
            ApprovalDecision::Deny => ApprovalState::Denied,
        };
        appr.revision += 1;
        let mut batch = vec![StoredEvent::ApprovalUpdated(appr.clone())];
        let mut released: Option<(TaskRunRecord, HeldRun)> = None;
        if decision == ApprovalDecision::Approve
            && let Some(held) = held_run
            && self
                .check_command(held.principal, held.command_id, &held.request_digest)
                .ok()
                .flatten()
                .is_none()
        {
            let run = TaskRunRecord {
                run_id: RunId::new_v4(),
                issue_id: held.issue_id,
                bot_id: held.bot_id,
                host_id,
                state: RunState::Queued,
                started_at: now_timestamp(),
                finished_at: None,
                latest_run_seq: 0,
            };
            batch.push(StoredEvent::RunUpdated(run.clone()));
            batch.push(StoredEvent::CommandRecorded {
                principal: held.principal,
                command_id: held.command_id.as_uuid(),
                request_digest: held.request_digest.clone(),
                response: SomadResponse::Run { run: run.clone() },
            });
            released = Some((run, held));
        }
        let (d_principal, d_cmd, d_digest) = decide_command;
        if decision == ApprovalDecision::Approve
            && let Some(mut meta) = self.state.approval_meta.get(&approval_id).cloned()
        {
            meta.approved_by = Some(d_principal);
            meta.approved_at = Some(now_timestamp());
            batch.push(StoredEvent::ApprovalMetaRecorded { approval_id, meta });
        }
        batch.push(StoredEvent::CommandRecorded {
            principal: d_principal,
            command_id: d_cmd.as_uuid(),
            request_digest: d_digest,
            response: SomadResponse::Approval {
                approval: appr.clone(),
            },
        });
        let span = if released.is_some() { 2 } else { 1 };
        let seq = self
            .append_with_span(StoredEvent::Batch(batch), span)
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Approvals,
            event: SomadEvent::ApprovalUpdated {
                approval: appr.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        if let Some((ref run, _)) = released
            && let Some(project_id) = self.state.issues.get(&run.issue_id).map(|i| i.project_id)
        {
            self.record_broadcast(BroadcastEvent {
                sequence: Sequence(seq.0 + 1),
                target_hint: EventTargetHint::Issue {
                    project_id,
                    issue_id: run.issue_id,
                },
                event: SomadEvent::RunUpdated { run: run.clone() },
                peer_tainted: false,
                inbox_principal: None,
            });
        }
        Ok((appr, released))
    }

    /// Applies an approval decision with `base_revision` optimistic concurrency check.
    pub fn apply_approval_decision(
        &mut self,
        approval_id: ApprovalId,
        base_revision: u64,
        decision: ApprovalDecision,
    ) -> Result<ApprovalRecord, ErrorCode> {
        let mut appr = self
            .state
            .approvals
            .get(&approval_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        if appr.revision != base_revision {
            return Err(ErrorCode::RevisionConflict);
        }
        if appr.state != ApprovalState::Pending {
            return Err(ErrorCode::RevisionConflict);
        }
        appr.state = match decision {
            ApprovalDecision::Approve => ApprovalState::Approved,
            ApprovalDecision::Deny => ApprovalState::Denied,
        };
        appr.revision += 1;
        let seq = self
            .append(StoredEvent::ApprovalUpdated(appr.clone()))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::Approvals,
            event: SomadEvent::ApprovalUpdated {
                approval: appr.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(appr)
    }

    /// Creates a peer handoff, optional hop/ancestor state, and `CommandRecorded` atomically in one WAL line.
    #[allow(clippy::too_many_arguments)]
    pub fn create_peer_handoff_with_command(
        &mut self,
        direction: HandoffDirection,
        from: QualifiedAddress,
        to: QualifiedAddress,
        issue_id: IssueId,
        origin: Origin,
        hop_state: Option<(u8, Vec<Uuid>)>,
        command: (Uuid, CommandId, String),
    ) -> Result<PeerHandoffRecord, ErrorCode> {
        let handoff = PeerHandoffRecord {
            handoff_id: ItemId::new_v4(),
            direction,
            from,
            to,
            issue_id,
            origin,
            status: HandoffStatus::PendingReview,
            review_challenge_id: Some(Uuid::new_v4().to_string()),
            receipt_hash: None,
            updated_at: now_timestamp(),
        };
        let (principal, command_id, request_digest) = command;
        let mut batch = vec![StoredEvent::PeerHandoffUpdated(handoff.clone())];
        if let Some((hops, ancestors)) = hop_state {
            batch.push(StoredEvent::IssueHopRecorded {
                issue_id,
                hops,
                ancestors,
            });
        }
        batch.push(StoredEvent::CommandRecorded {
            principal,
            command_id: command_id.as_uuid(),
            request_digest,
            response: SomadResponse::PeerHandoff {
                handoff: handoff.clone(),
            },
        });
        let seq = self
            .append(StoredEvent::Batch(batch))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::PeerHandoffs,
            event: SomadEvent::PeerHandoffUpdated {
                handoff: handoff.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(handoff)
    }

    /// Creates a peer handoff record with a single-use `review_challenge_id`.
    pub fn create_peer_handoff(
        &mut self,
        direction: HandoffDirection,
        from: QualifiedAddress,
        to: QualifiedAddress,
        issue_id: IssueId,
        origin: Origin,
    ) -> Result<PeerHandoffRecord, ErrorCode> {
        let handoff = PeerHandoffRecord {
            handoff_id: ItemId::new_v4(),
            direction,
            from,
            to,
            issue_id,
            origin,
            status: HandoffStatus::PendingReview,
            review_challenge_id: Some(Uuid::new_v4().to_string()),
            receipt_hash: None,
            updated_at: now_timestamp(),
        };
        let seq = self
            .append(StoredEvent::PeerHandoffUpdated(handoff.clone()))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::PeerHandoffs,
            event: SomadEvent::PeerHandoffUpdated {
                handoff: handoff.clone(),
            },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(handoff)
    }

    /// Reserves (or returns the existing) durable outbound `send_command_id` for a cross-server handoff.
    pub fn reserve_handoff_delivery(&mut self, handoff_id: ItemId) -> std::io::Result<Uuid> {
        if let Some(&existing) = self.state.handoff_deliveries.get(&handoff_id) {
            return Ok(existing);
        }
        let send_command_id = Uuid::new_v4();
        self.append(StoredEvent::HandoffDeliveryReserved {
            handoff_id,
            send_command_id,
        })?;
        Ok(send_command_id)
    }

    /// Cancels any pending cross-server handoffs targeting a revoked peer daemon.
    /// Propagates any WAL persistence failure so revocation never reports completion
    /// while a pending handoff remains uncancelled.
    pub fn cancel_pending_handoffs_for_peer(
        &mut self,
        daemon_name: &str,
    ) -> std::io::Result<Vec<ItemId>> {
        let targets: Vec<PeerHandoffRecord> = self
            .state
            .peer_handoffs
            .values()
            .filter(|h| {
                h.direction == HandoffDirection::CrossServer
                    && h.status == HandoffStatus::PendingReview
                    && h.to.daemon() == daemon_name
            })
            .cloned()
            .collect();
        let mut cancelled = Vec::new();
        for mut h in targets {
            h.review_challenge_id = None;
            h.status = HandoffStatus::Revoked;
            h.updated_at = now_timestamp();
            let seq = self.append(StoredEvent::PeerHandoffUpdated(h.clone()))?;
            self.record_broadcast(BroadcastEvent {
                sequence: seq,
                target_hint: EventTargetHint::PeerHandoffs,
                event: SomadEvent::PeerHandoffUpdated { handoff: h.clone() },
                peer_tainted: false,
                inbox_principal: None,
            });
            cancelled.push(h.handoff_id);
        }
        Ok(cancelled)
    }

    /// Reviews a peer handoff atomically with `CommandRecorded` and optional delivery `receipt_hash`.
    pub fn review_peer_handoff_with_command(
        &mut self,
        handoff_id: ItemId,
        challenge_id: &str,
        accept: bool,
        receipt_hash: Option<String>,
        command: (Uuid, CommandId, String),
    ) -> Result<PeerHandoffRecord, ErrorCode> {
        let mut h = self
            .state
            .peer_handoffs
            .get(&handoff_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        if h.status != HandoffStatus::PendingReview {
            return Err(ErrorCode::RevisionConflict);
        }
        if h.review_challenge_id.as_deref() != Some(challenge_id) {
            return Err(ErrorCode::Forbidden);
        }
        h.review_challenge_id = None;
        h.status = if accept {
            HandoffStatus::Accepted
        } else {
            HandoffStatus::Rejected
        };
        h.receipt_hash = receipt_hash;
        h.updated_at = now_timestamp();
        let (principal, command_id, request_digest) = command;
        let seq = self
            .append(StoredEvent::Batch(vec![
                StoredEvent::PeerHandoffUpdated(h.clone()),
                StoredEvent::CommandRecorded {
                    principal,
                    command_id: command_id.as_uuid(),
                    request_digest,
                    response: SomadResponse::PeerHandoff { handoff: h.clone() },
                },
            ]))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::PeerHandoffs,
            event: SomadEvent::PeerHandoffUpdated { handoff: h.clone() },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(h)
    }

    /// Reviews a peer handoff consuming its single-use `review_challenge_id`.
    pub fn review_peer_handoff(
        &mut self,
        handoff_id: ItemId,
        challenge_id: &str,
        accept: bool,
    ) -> Result<PeerHandoffRecord, ErrorCode> {
        let mut h = self
            .state
            .peer_handoffs
            .get(&handoff_id)
            .ok_or(ErrorCode::NotFound)?
            .clone();
        if h.status != HandoffStatus::PendingReview {
            return Err(ErrorCode::RevisionConflict);
        }
        if h.review_challenge_id.as_deref() != Some(challenge_id) {
            return Err(ErrorCode::Forbidden);
        }
        h.review_challenge_id = None;
        h.status = if accept {
            HandoffStatus::Accepted
        } else {
            HandoffStatus::Rejected
        };
        h.updated_at = now_timestamp();
        let seq = self
            .append(StoredEvent::PeerHandoffUpdated(h.clone()))
            .map_err(|_| ErrorCode::Internal)?;
        self.record_broadcast(BroadcastEvent {
            sequence: seq,
            target_hint: EventTargetHint::PeerHandoffs,
            event: SomadEvent::PeerHandoffUpdated { handoff: h.clone() },
            peer_tainted: false,
            inbox_principal: None,
        });
        Ok(h)
    }

    /// Records an activity entry.
    pub fn append_activity(
        &mut self,
        origin: Origin,
        action: &str,
        summary: String,
    ) -> std::io::Result<Sequence> {
        let seq = Sequence(self.state.high_water + 1);
        let entry = ActivityEntry {
            sequence: seq,
            origin,
            action: action.to_owned(),
            summary,
            timestamp: now_timestamp(),
        };
        self.append(StoredEvent::ActivityAdded(entry))
    }

    /// Queries activity entries after an optional cursor.
    pub fn query_activity(&self, after: Option<Sequence>, limit: u32) -> Vec<ActivityEntry> {
        let min_seq = after.map_or(0, |s| s.0);
        let max = (limit as usize).clamp(1, 500);
        self.state
            .activity
            .iter()
            .filter(|e| e.sequence.0 > min_seq)
            .take(max)
            .cloned()
            .collect()
    }

    /// Prunes activity entries through `through_sequence`.
    pub fn prune_activity(&mut self, through_sequence: Sequence) -> std::io::Result<()> {
        let _ = self.append(StoredEvent::ActivityPruned { through_sequence })?;
        Ok(())
    }

    /// Builds a local `Origin` for a human principal.
    #[allow(clippy::missing_panics_doc)]
    pub fn local_human_origin(daemon_name: &str, slug: &str, person_id: Uuid) -> Origin {
        Origin::new(
            slug.to_owned(),
            Principal {
                subject: PrincipalSubject::Person {
                    id: PersonId::from_uuid(person_id),
                },
                display_name: Some(slug.to_owned()),
            },
            DaemonName::parse(daemon_name)
                .unwrap_or_else(|_| DaemonName::parse("soma").expect("valid")),
            Vec::new(),
        )
    }

    /// Builds a local `Origin` for a bot principal.
    #[allow(clippy::missing_panics_doc)]
    pub fn local_bot_origin(daemon_name: &str, slug: &str, bot_id: Uuid) -> Origin {
        Origin::new(
            slug.to_owned(),
            Principal {
                subject: PrincipalSubject::Bot {
                    id: BotId::from_uuid(bot_id),
                },
                display_name: Some(slug.to_owned()),
            },
            DaemonName::parse(daemon_name)
                .unwrap_or_else(|_| DaemonName::parse("soma").expect("valid")),
            Vec::new(),
        )
    }
}

/// Default 6-column workflow matching Multica / Soma conventions.
pub fn default_workflow(project_id: ProjectId) -> WorkflowDefinition {
    let col =
        |key: &str, label: &str, category: &str, position: u32, next: &[&str]| WorkflowColumn {
            key: key.to_owned(),
            label: label.to_owned(),
            category: category.to_owned(),
            position,
            handoff_bot: None,
            starts_run_on_enter: false,
            allowed_next: next.iter().map(|s| (*s).to_owned()).collect(),
        };
    WorkflowDefinition {
        project_id,
        name: "Default".to_owned(),
        columns: vec![
            col(
                "backlog",
                "Backlog",
                "backlog",
                0,
                &["todo", "in_progress", "cancelled"],
            ),
            col(
                "todo",
                "Todo",
                "unstarted",
                1,
                &["in_progress", "blocked", "cancelled"],
            ),
            col(
                "in_progress",
                "In Progress",
                "in_progress",
                2,
                &["in_review", "blocked", "done", "cancelled"],
            ),
            col(
                "in_review",
                "In Review",
                "delivered",
                3,
                &["done", "in_progress", "cancelled"],
            ),
            col(
                "blocked",
                "Blocked",
                "blocked",
                4,
                &["todo", "in_progress", "cancelled"],
            ),
            col("done", "Done", "done", 5, &[]),
            col("cancelled", "Cancelled", "closed", 6, &[]),
        ],
        revision: 1,
    }
}

fn is_terminal_status(state: &StoreState, project_id: ProjectId, status: &str) -> bool {
    state
        .workflows
        .get(&project_id)
        .and_then(|wf| wf.columns.iter().find(|c| c.key == status))
        .is_some_and(|c| c.category == "done" || c.category == "closed")
}

/// Extracts `@<slug>` mentions from comment text.
fn extract_mentions(body: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_lowercase()
                    || bytes[end].is_ascii_digit()
                    || bytes[end] == b'-')
            {
                end += 1;
            }
            if end > start {
                out.insert(body[start..end].to_owned());
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}
