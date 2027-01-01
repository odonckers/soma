//! Deterministic live projections updated from `SomadSnapshot`, `SomadEvent`, and `TurnDeltaFrame`.

use std::collections::BTreeMap;

use synapse::ids::{
    ApprovalId, AutopilotId, BotId, HostId, IssueId, ItemId, ProjectId, RunId, Sequence, SessionId,
    SquadId, ThreadId, Timestamp, TurnId, WorkspaceId,
};
use synapse::replay::{DenseRunLogTracker, RunLogStep, StreamStep, SubscriptionStreamState};
use synapse::somad::{
    ApprovalRecord, AutopilotRecord, BotDescriptor, GroupRoomRosterView, HostDescriptor, InboxItem,
    IssueComment, IssueRecord, PeerHandoffRecord, ProjectChatBinding, ProjectRecord,
    QueuedRoomTurnView, RoomPresenceActivity, RoomPresenceEntry, RoomPresenceFrame,
    RoomScopeSummary, RunLogLine, SessionKind, SessionRecord, SomadEvent, SomadSnapshot,
    SquadRecord, TaskRunRecord, TurnDeltaFrame, TurnRecord, WorkflowDefinition, WorkspaceRecord,
};

/// Live projection of federated hosts and bots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryProjection {
    pub hosts: BTreeMap<HostId, HostDescriptor>,
    pub bots: BTreeMap<BotId, BotDescriptor>,
}

impl DirectoryProjection {
    pub fn apply_snapshot(&mut self, hosts: Vec<HostDescriptor>, bots: Vec<BotDescriptor>) {
        self.hosts = hosts.into_iter().map(|h| (h.host_id, h)).collect();
        self.bots = bots.into_iter().map(|b| (b.bot_id, b)).collect();
    }

    pub fn apply_event(&mut self, event: &SomadEvent) {
        match event {
            SomadEvent::HostUpdated { host } => {
                self.hosts.insert(host.host_id, host.clone());
            }
            SomadEvent::BotUpdated { bot } => {
                self.bots.insert(bot.bot_id, bot.clone());
            }
            _ => {}
        }
    }
}

/// Live projection of a workspace and its projects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceProjection {
    pub workspace: Option<WorkspaceRecord>,
    pub projects: BTreeMap<ProjectId, ProjectRecord>,
}

impl WorkspaceProjection {
    pub fn apply_snapshot(&mut self, workspace: WorkspaceRecord, projects: Vec<ProjectRecord>) {
        self.workspace = Some(workspace);
        self.projects = projects.into_iter().map(|p| (p.project_id, p)).collect();
    }

    pub fn apply_event(&mut self, event: &SomadEvent) {
        if let SomadEvent::ProjectUpdated { project } = event
            && self
                .workspace
                .as_ref()
                .is_none_or(|w| w.workspace_id == project.workspace_id)
        {
            self.projects.insert(project.project_id, project.clone());
        }
    }

    pub fn verified_project_chat(&self, project_id: ProjectId) -> Option<&ProjectChatBinding> {
        self.projects
            .get(&project_id)
            .and_then(|p| p.private_chat.as_ref())
    }
}

/// Live projection of a project board, workflow, and issues.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectProjection {
    pub project: Option<ProjectRecord>,
    pub workflow: Option<WorkflowDefinition>,
    pub issues: BTreeMap<IssueId, IssueRecord>,
}

impl ProjectProjection {
    pub fn apply_snapshot(
        &mut self,
        project: ProjectRecord,
        workflow: WorkflowDefinition,
        issues: Vec<IssueRecord>,
    ) {
        self.project = Some(project);
        self.workflow = Some(workflow);
        self.issues = issues.into_iter().map(|i| (i.issue_id, i)).collect();
    }

    pub fn apply_event(&mut self, event: &SomadEvent) {
        match event {
            SomadEvent::IssueUpdated { issue } => {
                self.issues.insert(issue.issue_id, issue.clone());
            }
            SomadEvent::ProjectUpdated { project }
                if self
                    .project
                    .as_ref()
                    .is_some_and(|p| p.project_id == project.project_id) =>
            {
                self.project = Some(project.clone());
            }
            _ => {}
        }
    }

    pub fn verified_project_chat(&self) -> Option<&ProjectChatBinding> {
        self.project.as_ref().and_then(|p| p.private_chat.as_ref())
    }
}

/// Live projection of a single issue, its threaded comments, and task runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IssueProjection {
    pub issue: Option<IssueRecord>,
    pub comments: Vec<IssueComment>,
    pub runs: BTreeMap<RunId, TaskRunRecord>,
}

impl IssueProjection {
    pub fn apply_snapshot(
        &mut self,
        issue: IssueRecord,
        comments: Vec<IssueComment>,
        runs: Vec<TaskRunRecord>,
    ) {
        self.issue = Some(issue);
        self.comments = comments;
        self.runs = runs.into_iter().map(|r| (r.run_id, r)).collect();
    }

    pub fn apply_event(&mut self, event: &SomadEvent) {
        match event {
            SomadEvent::IssueUpdated { issue } => {
                self.issue = Some(issue.clone());
            }
            SomadEvent::CommentAdded { comment } => {
                if let Some(existing) = self
                    .comments
                    .iter_mut()
                    .find(|c| c.comment_id == comment.comment_id)
                {
                    *existing = comment.clone();
                } else {
                    self.comments.push(comment.clone());
                }
            }
            SomadEvent::RunUpdated { run } => {
                self.runs.insert(run.run_id, run.clone());
            }
            _ => {}
        }
    }
}

/// Live projection of a dense-sequenced task run log (`run_seq: 1..`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunLogProjection {
    pub run: Option<TaskRunRecord>,
    pub lines: BTreeMap<u64, RunLogLine>,
    pub evicted_through: u64,
    tracker: DenseRunLogTracker,
}

impl RunLogProjection {
    pub fn apply_snapshot(
        &mut self,
        run: TaskRunRecord,
        lines: Vec<RunLogLine>,
        evicted_through: u64,
    ) {
        self.run = Some(run);
        self.evicted_through = evicted_through;
        self.tracker = DenseRunLogTracker::new();
        self.tracker.evict_through(evicted_through);
        self.lines.clear();
        for line in lines {
            if matches!(
                self.tracker.observe(line.run_seq),
                RunLogStep::Apply | RunLogStep::Gap { .. }
            ) {
                self.lines.insert(line.run_seq, line);
            }
        }
    }

    /// Applies a `RunUpdated` or `RunLogAppended` event, returning any newly detected gap.
    pub fn apply_event(&mut self, event: &SomadEvent) -> Option<(u64, u64)> {
        match event {
            SomadEvent::RunUpdated { run } => {
                self.run = Some(run.clone());
                None
            }
            SomadEvent::RunLogAppended { line } => match self.tracker.observe(line.run_seq) {
                RunLogStep::Apply => {
                    self.lines.insert(line.run_seq, line.clone());
                    None
                }
                RunLogStep::Gap { start, end } => {
                    self.lines.insert(line.run_seq, line.clone());
                    Some((start, end))
                }
                RunLogStep::Duplicate => None,
            },
            _ => None,
        }
    }

    /// Currently missing contiguous `run_seq` ranges `(start..=end)`.
    pub fn missing_ranges(&self) -> &[(u64, u64)] {
        self.tracker.missing_ranges()
    }

    /// Total count of unavailable log lines across all known gaps.
    pub fn unavailable_count(&self) -> u64 {
        self.tracker.unavailable_count()
    }
}

/// Live projection of the issue-grouped inbox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboxProjection {
    pub items: BTreeMap<IssueId, InboxItem>,
}

impl InboxProjection {
    pub fn apply_snapshot(&mut self, items: Vec<InboxItem>) {
        self.items = items.into_iter().map(|i| (i.issue_id, i)).collect();
    }

    pub fn apply_event(&mut self, event: &SomadEvent) {
        if let SomadEvent::InboxUpdated { item } = event {
            self.items.insert(item.issue_id, item.clone());
        }
    }
}

/// Live projection of single-flight approvals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalsProjection {
    pub approvals: BTreeMap<ApprovalId, ApprovalRecord>,
}

impl ApprovalsProjection {
    pub fn apply_snapshot(&mut self, approvals: Vec<ApprovalRecord>) {
        self.approvals = approvals.into_iter().map(|a| (a.approval_id, a)).collect();
    }

    pub fn apply_event(&mut self, event: &SomadEvent) {
        if let SomadEvent::ApprovalUpdated { approval } = event {
            self.approvals
                .insert(approval.approval_id, approval.clone());
        }
    }
}

/// Live projection of a chat session/thread with durable turns and ephemeral streaming deltas.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThreadProjection {
    pub session: Option<SessionRecord>,
    pub turns: Vec<TurnRecord>,
    /// In-flight ephemeral streaming buffers keyed by `(turn_id, item_id)`.
    pub streaming_buffers: BTreeMap<(TurnId, ItemId), String>,
    /// Authoritative `GroupRoom` roster snapshot when subscribed to a group room.
    pub roster: Option<GroupRoomRosterView>,
    /// Oracle-free caller-scoped Vault summary for the group room.
    pub scope_summary: Option<RoomScopeSummary>,
    /// Ephemeral live presence entries keyed by canonical principal ID.
    pub live_presence: BTreeMap<String, RoomPresenceEntry>,
    /// Monotonic expiry deadlines corresponding to `live_presence` entries (`INV-PAIR-05`).
    presence_expiry: BTreeMap<String, std::time::Instant>,
    /// Active/queued bot turns inside the group room.
    pub turn_queue: Vec<QueuedRoomTurnView>,
}

impl ThreadProjection {
    pub fn apply_snapshot(&mut self, session: SessionRecord, turns: Vec<TurnRecord>) {
        self.session = Some(session);
        self.turns = turns;
        self.streaming_buffers.clear();
    }

    pub fn apply_group_snapshot(
        &mut self,
        session: SessionRecord,
        turns: Vec<TurnRecord>,
        roster: Option<GroupRoomRosterView>,
        scope_summary: Option<RoomScopeSummary>,
        live_presence: Vec<RoomPresenceEntry>,
        turn_queue: Vec<QueuedRoomTurnView>,
    ) {
        let now = std::time::Instant::now();
        self.session = Some(session);
        self.turns = turns;
        self.streaming_buffers.clear();
        self.roster = roster;
        self.scope_summary = scope_summary;
        self.live_presence.clear();
        self.presence_expiry.clear();
        for p in live_presence {
            if p.expires_in_ms > 0 {
                self.presence_expiry.insert(
                    p.principal_id.clone(),
                    now + std::time::Duration::from_millis(p.expires_in_ms),
                );
                self.live_presence.insert(p.principal_id.clone(), p);
            }
        }
        self.turn_queue = turn_queue;
    }

    /// Removes any presence entries whose TTL has elapsed.
    pub fn prune_expired_presence(&mut self) {
        let now = std::time::Instant::now();
        let expired: Vec<String> = self
            .presence_expiry
            .iter()
            .filter(|(_, deadline)| **deadline <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.presence_expiry.remove(&id);
            self.live_presence.remove(&id);
        }
    }

    /// Returns currently active (non-expired) presence entries.
    pub fn active_presence(&mut self) -> &BTreeMap<String, RoomPresenceEntry> {
        self.prune_expired_presence();
        &self.live_presence
    }

    /// Applies an ephemeral `RoomPresenceFrame` without modifying replay cursors.
    pub fn apply_room_presence(&mut self, frame: &RoomPresenceFrame) {
        self.prune_expired_presence();
        if frame.activity == RoomPresenceActivity::Idle || frame.expires_in_ms == 0 {
            self.live_presence.remove(&frame.principal_id);
            self.presence_expiry.remove(&frame.principal_id);
        } else {
            let ttl_ms = frame
                .expires_in_ms
                .min(synapse::somad::MAX_ROOM_PRESENCE_TTL_MS);
            self.presence_expiry.insert(
                frame.principal_id.clone(),
                std::time::Instant::now() + std::time::Duration::from_millis(ttl_ms),
            );
            self.live_presence.insert(
                frame.principal_id.clone(),
                RoomPresenceEntry {
                    principal_id: frame.principal_id.clone(),
                    activity: frame.activity,
                    expires_in_ms: ttl_ms,
                },
            );
        }
    }

    /// Immediately clears all cached room state on `ResyncReason::VisibilityRevoked` (`INV-PAIR-03`).
    pub fn purge_on_visibility_revoked(&mut self) {
        self.session = None;
        self.turns.clear();
        self.streaming_buffers.clear();
        self.roster = None;
        self.scope_summary = None;
        self.live_presence.clear();
        self.presence_expiry.clear();
        self.turn_queue.clear();
    }

    #[allow(clippy::missing_panics_doc, clippy::too_many_lines)]
    pub fn apply_event(&mut self, sequence: Sequence, event: &SomadEvent) {
        match event {
            SomadEvent::TurnCommitted {
                thread_id,
                turn_id,
                item_id,
                origin,
                text,
                roster_revision,
                conf_audience,
                mentions,
                reply_to_turn_id,
                dispatch_override,
                sender_host_id,
                sender_device_id,
            } => {
                self.streaming_buffers.remove(&(*turn_id, *item_id));
                if !self
                    .turns
                    .iter()
                    .any(|t| t.turn_id == *turn_id && t.item_id == *item_id)
                {
                    self.turns.push(TurnRecord {
                        turn_id: *turn_id,
                        thread_id: *thread_id,
                        item_id: *item_id,
                        origin: origin.clone(),
                        text: text.clone(),
                        sequence,
                        created_at: Timestamp::parse("1970-01-01T00:00:00Z")
                            .expect("epoch timestamp is valid"),
                        roster_revision: *roster_revision,
                        conf_audience: conf_audience.clone(),
                        mentions: mentions.clone(),
                        reply_to_turn_id: *reply_to_turn_id,
                        dispatch_override: *dispatch_override,
                        sender_host_id: *sender_host_id,
                        sender_device_id: sender_device_id.clone(),
                    });
                }
                if let Some(session) = &mut self.session
                    && sequence > session.latest_sequence
                {
                    session.latest_sequence = sequence;
                }
            }
            SomadEvent::GroupRoomUpdated {
                session,
                settings_revision,
                trigger_mode,
                lead_bot_id,
                history_visibility,
                archived,
            } => {
                self.session = Some(session.clone());
                if let Some(roster) = &mut self.roster {
                    roster.settings_revision = *settings_revision;
                    roster.trigger_mode = *trigger_mode;
                    roster.lead_bot_id = *lead_bot_id;
                    roster.history_visibility = *history_visibility;
                    roster.archived = *archived;
                }
            }
            SomadEvent::GroupRoomRosterChanged {
                roster_revision,
                human_members,
                bot_participants,
                removed_principal_id,
                ..
            } => {
                if let Some(session) = &mut self.session
                    && let SessionKind::GroupRoom {
                        roster_revision: s_rev,
                        human_members: s_humans,
                        bot_participants: s_bots,
                        ..
                    } = &mut session.kind
                {
                    *s_rev = *roster_revision;
                    s_humans.clone_from(human_members);
                    s_bots.clone_from(bot_participants);
                }
                if let Some(roster) = &mut self.roster {
                    roster.roster_revision = *roster_revision;
                    roster.human_members.clone_from(human_members);
                    roster.bot_participants.clone_from(bot_participants);
                }
                // Invalidate stale scope_summary & prune turns inadmissible under the new roster (#4).
                if let Some(host_id) = self.session.as_ref().and_then(|s| match &s.kind {
                    SessionKind::GroupRoom { host_id, .. } => Some(*host_id),
                    _ => None,
                }) {
                    let v_now: std::collections::BTreeSet<String> = human_members
                        .iter()
                        .map(|m| {
                            if m.principal.host_id == host_id {
                                format!("person:{}", m.principal.id)
                            } else {
                                format!("peer:{}:person:{}", m.principal.host_id, m.principal.id)
                            }
                        })
                        .collect();
                    let is_from_join = self.session.as_ref().is_some_and(|s| {
                        matches!(
                            &s.kind,
                            SessionKind::GroupRoom {
                                history_visibility: synapse::somad::HistoryVisibilityMode::FromJoin,
                                ..
                            }
                        )
                    });
                    if is_from_join && !v_now.is_empty() {
                        self.turns.retain(|t| {
                            t.conf_audience.is_empty() || v_now.is_subset(&t.conf_audience)
                        });
                    }
                }
                self.scope_summary = None;
                if let Some(removed) = removed_principal_id {
                    self.live_presence.remove(removed);
                    self.presence_expiry.remove(removed);
                }
            }
            SomadEvent::RoomTurnQueueUpdated { queue, .. } => {
                self.turn_queue.clone_from(queue);
                if let Some(roster) = &mut self.roster {
                    roster.turn_queue.clone_from(queue);
                }
            }
            SomadEvent::RoomTurnCancelled { turn_id, .. } => {
                self.streaming_buffers.retain(|(tid, _), _| tid != turn_id);
                self.turn_queue.retain(|t| t.turn_id != *turn_id);
            }
            _ => {}
        }
    }

    /// Appends an ephemeral credit-gated `TurnDeltaFrame` into the live buffer.
    pub fn apply_turn_delta(&mut self, delta: &TurnDeltaFrame) {
        self.streaming_buffers
            .entry((delta.turn_id, delta.item_id))
            .or_default()
            .push_str(&delta.text_delta);
    }
}

/// Live projection of workspace squads and autopilots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutomationProjection {
    pub squads: BTreeMap<SquadId, SquadRecord>,
    pub autopilots: BTreeMap<AutopilotId, AutopilotRecord>,
}

impl AutomationProjection {
    pub fn apply_snapshot(&mut self, squads: Vec<SquadRecord>, autopilots: Vec<AutopilotRecord>) {
        self.squads = squads.into_iter().map(|s| (s.squad_id, s)).collect();
        self.autopilots = autopilots
            .into_iter()
            .map(|a| (a.autopilot_id, a))
            .collect();
    }

    pub fn apply_event(&mut self, event: &SomadEvent) {
        match event {
            SomadEvent::SquadUpdated { squad } => {
                self.squads.insert(squad.squad_id, squad.clone());
            }
            SomadEvent::AutopilotUpdated { autopilot } => {
                self.autopilots
                    .insert(autopilot.autopilot_id, autopilot.clone());
            }
            _ => {}
        }
    }
}

/// Live projection of federated peer handoffs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerHandoffsProjection {
    pub handoffs: BTreeMap<ItemId, PeerHandoffRecord>,
}

impl PeerHandoffsProjection {
    pub fn apply_snapshot(&mut self, handoffs: Vec<PeerHandoffRecord>) {
        self.handoffs = handoffs.into_iter().map(|h| (h.handoff_id, h)).collect();
    }

    pub fn apply_event(&mut self, event: &SomadEvent) {
        if let SomadEvent::PeerHandoffUpdated { handoff } = event {
            self.handoffs.insert(handoff.handoff_id, handoff.clone());
        }
    }
}

/// Pre-filtered multi-host `Catalog` projection with disconnected freshness lease (`§6.3`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogProjection {
    pub catalog_revision: u64,
    pub profile_id: Option<uuid::Uuid>,
    pub layout_revision: u64,
    pub hosts: BTreeMap<HostId, synapse::somad::CatalogHostEntry>,
    pub workspaces: Vec<synapse::somad::CatalogWorkspaceEntry>,
    pub favorites: Vec<synapse::somad::FavoriteBotEntry>,
    pub spaces: Vec<synapse::somad::CatalogSpaceEntry>,
    pub squads: BTreeMap<(HostId, synapse::ids::SquadId), synapse::somad::CatalogSquadEntry>,
    pub bots: BTreeMap<(HostId, BotId), synapse::somad::CatalogBotEntry>,
    pub vaults:
        BTreeMap<(HostId, synapse::engram::VaultId), synapse::somad::VaultOwnershipDescriptor>,
    pub quarantined: bool,
}

impl CatalogProjection {
    #[allow(clippy::too_many_arguments)]
    pub fn apply_snapshot(
        &mut self,
        catalog_revision: u64,
        hosts: Vec<synapse::somad::CatalogHostEntry>,
        workspaces: Vec<synapse::somad::CatalogWorkspaceEntry>,
        spaces: Vec<synapse::somad::CatalogSpaceEntry>,
        squads: Vec<synapse::somad::CatalogSquadEntry>,
        bots: Vec<synapse::somad::CatalogBotEntry>,
        vaults: Vec<synapse::somad::VaultOwnershipDescriptor>,
    ) {
        self.catalog_revision = catalog_revision;
        self.hosts = hosts.into_iter().map(|h| (h.host_id, h)).collect();
        self.workspaces = workspaces;
        self.spaces = spaces;
        self.squads = squads
            .into_iter()
            .map(|s| ((s.host_id, s.squad_id), s))
            .collect();
        self.bots = bots
            .into_iter()
            .map(|b| ((b.host_id, b.bot_id), b))
            .collect();
        self.vaults = vaults
            .into_iter()
            .map(|v| ((v.host_id, v.vault_id), v))
            .collect();
        self.quarantined = false;
    }

    #[allow(clippy::too_many_lines)]
    pub fn apply_event(&mut self, sequence: Sequence, event: &SomadEvent) {
        match event {
            SomadEvent::CatalogUpdated {
                host_id,
                policy_generation,
                issuer_host_id: _,
                profile_id,
                space_id,
                layout_revision,
                favorites,
                spaces,
                changed,
                host,
                bot,
                squad,
                vault,
            } => {
                // Ignore events scoped to a different Profile (`PS-05/09`).
                if let (Some(my_pid), Some(evt_pid)) = (self.profile_id, profile_id)
                    && my_pid != *evt_pid
                {
                    return;
                }
                self.catalog_revision = self.catalog_revision.max(sequence.0);
                if let Some(rev) = layout_revision {
                    self.layout_revision = self.layout_revision.max(*rev);
                    for space in &mut self.spaces {
                        if profile_id.is_none_or(|p| space.profile_id == p) {
                            space.layout_revision = space.layout_revision.max(*rev);
                        }
                    }
                }
                if let Some(new_favs) = favorites {
                    self.favorites.clone_from(new_favs);
                }
                if let Some(new_spaces) = spaces {
                    self.spaces.clone_from(new_spaces);
                    for entry in self.bots.values_mut() {
                        entry.space_placements.retain(|p| {
                            new_spaces
                                .iter()
                                .any(|s| s.profile_id == p.profile_id && s.space_id == p.space_id)
                        });
                    }
                }
                for delta in changed {
                    if let Some(bid) = delta.bot_id
                        && let Some(entry) = self.bots.get_mut(&(delta.target_host_id, bid))
                        && let (Some(pid), Some(sid)) = (profile_id, space_id)
                    {
                        if let Some(existing) = entry
                            .space_placements
                            .iter_mut()
                            .find(|p| p.profile_id == *pid && p.space_id == *sid)
                        {
                            existing.placement = delta.placement;
                            existing.sort_order = delta.sort_order;
                            existing.collapsed_default = delta.collapsed_default;
                        } else {
                            entry
                                .space_placements
                                .push(synapse::somad::SpacePlacementHint {
                                    profile_id: *pid,
                                    space_id: *sid,
                                    placement: delta.placement,
                                    sort_order: delta.sort_order,
                                    collapsed_default: delta.collapsed_default,
                                });
                        }
                    }
                }
                if let Some(h) = host {
                    self.hosts.insert(*host_id, (**h).clone());
                } else if let Some(entry) = self.hosts.get_mut(host_id) {
                    entry.policy_generation = entry.policy_generation.max(*policy_generation);
                }
                if let Some(b) = bot {
                    self.bots.insert((b.host_id, b.bot_id), (**b).clone());
                }
                if let Some(s) = squad {
                    self.squads.insert((s.host_id, s.squad_id), (**s).clone());
                }
                if let Some(v) = vault {
                    self.vaults.insert((v.host_id, v.vault_id), (**v).clone());
                }
                self.recompute_space_counts();
            }
            SomadEvent::CatalogEntryRemoved {
                host_id,
                policy_generation,
                bot_id,
                squad_id,
                vault_id,
            } => {
                self.catalog_revision = self.catalog_revision.max(sequence.0);
                if let Some(entry) = self.hosts.get_mut(host_id) {
                    entry.policy_generation = entry.policy_generation.max(*policy_generation);
                }
                if let Some(bid) = bot_id {
                    self.bots.remove(&(*host_id, *bid));
                }
                if let Some(sid) = squad_id {
                    self.squads.remove(&(*host_id, *sid));
                }
                if let Some(vid) = vault_id {
                    self.vaults.remove(&(*host_id, *vid));
                }
                self.recompute_space_counts();
            }
            SomadEvent::TeamMoved {
                host_id,
                policy_generation,
                bot,
                updated_squads,
                removed_squad_ids,
            } => {
                self.catalog_revision = self.catalog_revision.max(sequence.0);
                if let Some(entry) = self.hosts.get_mut(host_id) {
                    entry.policy_generation = entry.policy_generation.max(*policy_generation);
                }
                if let Some(b) = bot {
                    self.bots.insert((b.host_id, b.bot_id), b.clone());
                }
                for qid in removed_squad_ids {
                    self.squads.remove(&(
                        qid.host_id,
                        synapse::ids::SquadId::from_uuid(qid.resource_id),
                    ));
                }
                for s in updated_squads {
                    self.squads.insert((s.host_id, s.squad_id), s.clone());
                }
                self.recompute_space_counts();
            }
            _ => {}
        }
    }

    fn recompute_space_counts(&mut self) {
        let bots = u32::try_from(self.bots.len()).unwrap_or(u32::MAX);
        let squads = u32::try_from(self.squads.len()).unwrap_or(u32::MAX);
        let vaults = u32::try_from(self.vaults.len()).unwrap_or(u32::MAX);
        for space in &mut self.spaces {
            space.visible_counts.bots = bots;
            space.visible_counts.squads = squads;
            space.visible_counts.vaults = vaults;
        }
    }

    /// Quarantines cached entries upon `VisibilityRevoked` or disconnected freshness expiry.
    pub fn quarantine(&mut self) {
        self.quarantined = true;
    }

    /// Returns `true` when cached Vault/Catalog data is within the freshness lease window.
    pub fn is_fresh(
        elapsed_disconnected: std::time::Duration,
        lease_ttl: std::time::Duration,
    ) -> bool {
        elapsed_disconnected <= lease_ttl
    }
}

/// Tagged state projection covering every `SomadSubscriptionTarget`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionState {
    Empty,
    Directory(DirectoryProjection),
    Workspace(WorkspaceProjection),
    Project(ProjectProjection),
    Issue(IssueProjection),
    RunLog(RunLogProjection),
    Inbox(InboxProjection),
    Approvals(ApprovalsProjection),
    Thread(ThreadProjection),
    Automation(AutomationProjection),
    PeerHandoffs(PeerHandoffsProjection),
    Catalog(CatalogProjection),
    BotInspector(BotInspectorProjection),
    RunTrace(RunTraceProjection),
}

/// Live structured run trace projection with independent dense `run_seq` gap tracking
/// and monotonic `summary_revision` updates (`ADR-0014`, `OBS-03`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunTraceProjection {
    pub profile_id: Option<uuid::Uuid>,
    pub target_host_id: Option<HostId>,
    pub run_id: Option<RunId>,
    pub selection_generation: u64,
    pub client_fence_epoch: u64,
    pub through_run_seq: u64,
    pub contiguous_run_seq: u64,
    pub summary: Option<synapse::somad::RunTraceSummary>,
    pub retention: Option<synapse::somad::TraceRetentionInfo>,
    pub spans: BTreeMap<uuid::Uuid, synapse::somad::RunTraceSpan>,
    pub missing_ranges: Vec<(u64, u64)>,
}

impl RunTraceProjection {
    #[allow(clippy::too_many_arguments)]
    pub fn apply_snapshot(
        &mut self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        run_id: RunId,
        selection_generation: u64,
        through_run_seq: u64,
        summary: synapse::somad::RunTraceSummary,
        retention: synapse::somad::TraceRetentionInfo,
    ) {
        self.profile_id = Some(profile_id);
        self.target_host_id = Some(target_host_id);
        self.run_id = Some(run_id);
        self.selection_generation = selection_generation;
        self.through_run_seq = self.through_run_seq.max(through_run_seq);
        if self
            .summary
            .as_ref()
            .is_none_or(|s| summary.summary_revision >= s.summary_revision)
        {
            self.summary = Some(summary);
        }
        self.retention = Some(retention);
    }

    /// Applies an event, returning `false` if a gap was detected and application paused.
    pub fn apply_event(&mut self, event: &SomadEvent) -> bool {
        match event {
            SomadEvent::RunStepUpdated {
                run_id,
                selection_generation,
                mutation,
                summary,
                ..
            } => {
                if self.run_id.is_some_and(|r| r != *run_id)
                    || *selection_generation < self.selection_generation
                {
                    return true;
                }
                if mutation.run_seq <= self.contiguous_run_seq {
                    // Duplicate already applied.
                    return true;
                }
                if mutation.run_seq > self.contiguous_run_seq.saturating_add(1) {
                    let gap = (
                        self.contiguous_run_seq.saturating_add(1),
                        mutation.run_seq - 1,
                    );
                    if !self.missing_ranges.contains(&gap) {
                        self.missing_ranges.push(gap);
                    }
                    return false;
                }
                self.contiguous_run_seq = mutation.run_seq;
                self.through_run_seq = self.through_run_seq.max(mutation.run_seq);
                if let Some(span) = &mutation.span {
                    self.spans.insert(span.step_id, span.clone());
                } else if let Some(existing) = self.spans.get_mut(&mutation.step_id)
                    && let Some(desc) = &mutation.descriptor
                {
                    match mutation.chunk_field {
                        Some(synapse::somad::TracePayloadField::Input) => {
                            existing.input = desc.clone();
                        }
                        Some(synapse::somad::TracePayloadField::Result) => {
                            existing.result = desc.clone();
                        }
                        None => {}
                    }
                    existing.latest_run_seq = mutation.run_seq;
                }
                if let Some(s) = summary
                    && self
                        .summary
                        .as_ref()
                        .is_none_or(|cur| s.summary_revision >= cur.summary_revision)
                {
                    self.summary = Some(s.clone());
                }
                true
            }
            SomadEvent::RunTraceSummaryUpdated {
                run_id,
                selection_generation,
                through_run_seq,
                summary,
                ..
            } => {
                if self.run_id.is_some_and(|r| r != *run_id)
                    || *selection_generation < self.selection_generation
                {
                    return true;
                }
                self.through_run_seq = self.through_run_seq.max(*through_run_seq);
                if self
                    .summary
                    .as_ref()
                    .is_none_or(|cur| summary.summary_revision >= cur.summary_revision)
                {
                    self.summary = Some(summary.clone());
                }
                true
            }
            _ => true,
        }
    }

    /// Purges all cached spans, summaries, and watermarks and advances `client_fence_epoch`.
    pub fn purge(&mut self) {
        self.client_fence_epoch = self.client_fence_epoch.saturating_add(1);
        self.profile_id = None;
        self.target_host_id = None;
        self.run_id = None;
        self.through_run_seq = 0;
        self.contiguous_run_seq = 0;
        self.summary = None;
        self.retention = None;
        self.spans.clear();
        self.missing_ranges.clear();
    }
}

/// Live Bot Inspector projection with monotonic `selection_generation` drop guard
/// and automatic `active_run_id` dense `(run_id, run_seq)` run-log tracking (`PS-12`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BotInspectorProjection {
    pub active_selection_generation: u64,
    pub snapshot: Option<synapse::somad::BotInspectorSnapshotData>,
    pub active_run_id: Option<synapse::ids::RunId>,
    pub run_log: RunLogProjection,
    pub quarantined: bool,
}

impl BotInspectorProjection {
    pub fn advance_selection_generation(&mut self) -> u64 {
        self.active_selection_generation = self.active_selection_generation.saturating_add(1);
        self.active_selection_generation
    }

    /// Applies a snapshot only when `snapshot.selection_generation >= active_selection_generation`.
    pub fn apply_snapshot(&mut self, snapshot: synapse::somad::BotInspectorSnapshotData) -> bool {
        if snapshot.selection_generation < self.active_selection_generation {
            return false;
        }
        self.active_selection_generation = snapshot.selection_generation;
        if snapshot.active_run_id != self.active_run_id {
            self.active_run_id = snapshot.active_run_id;
            self.run_log = RunLogProjection::default();
        }
        self.snapshot = Some(snapshot);
        self.quarantined = false;
        true
    }

    pub fn apply_event(&mut self, event: &SomadEvent) -> bool {
        if let SomadEvent::BotInspectorUpdated { snapshot } = event {
            return self.apply_snapshot((**snapshot).clone());
        }
        if let SomadEvent::RunLogAppended { line } = event
            && self.active_run_id == Some(line.run_id)
        {
            return self.run_log.apply_event(event).is_some();
        }
        false
    }

    pub fn quarantine(&mut self) {
        self.quarantined = true;
        self.snapshot = None;
    }
}

impl ProjectionState {
    #[allow(clippy::too_many_lines)]
    pub fn apply_snapshot(&mut self, snapshot: SomadSnapshot) {
        match snapshot {
            SomadSnapshot::Directory { hosts, bots } => {
                let mut proj = DirectoryProjection::default();
                proj.apply_snapshot(hosts, bots);
                *self = Self::Directory(proj);
            }
            SomadSnapshot::Workspace {
                workspace,
                projects,
            } => {
                let mut proj = WorkspaceProjection::default();
                proj.apply_snapshot(workspace, projects);
                *self = Self::Workspace(proj);
            }
            SomadSnapshot::Project {
                project,
                workflow,
                issues,
            } => {
                let mut proj = ProjectProjection::default();
                proj.apply_snapshot(project, workflow, issues);
                *self = Self::Project(proj);
            }
            SomadSnapshot::Issue {
                issue,
                comments,
                runs,
            } => {
                let mut proj = IssueProjection::default();
                proj.apply_snapshot(issue, comments, runs);
                *self = Self::Issue(proj);
            }
            SomadSnapshot::RunLog {
                run,
                lines,
                evicted_through,
            } => {
                let mut proj = RunLogProjection::default();
                proj.apply_snapshot(run, lines, evicted_through);
                *self = Self::RunLog(proj);
            }
            SomadSnapshot::Inbox { items } => {
                let mut proj = InboxProjection::default();
                proj.apply_snapshot(items);
                *self = Self::Inbox(proj);
            }
            SomadSnapshot::Approvals { approvals } => {
                let mut proj = ApprovalsProjection::default();
                proj.apply_snapshot(approvals);
                *self = Self::Approvals(proj);
            }
            SomadSnapshot::Thread {
                session,
                turns,
                roster,
                scope_summary,
                live_presence,
                turn_queue,
            } => {
                let mut proj = ThreadProjection::default();
                proj.apply_group_snapshot(
                    session,
                    turns,
                    roster,
                    scope_summary,
                    live_presence,
                    turn_queue,
                );
                *self = Self::Thread(proj);
            }
            SomadSnapshot::Automation { squads, autopilots } => {
                let mut proj = AutomationProjection::default();
                proj.apply_snapshot(squads, autopilots);
                *self = Self::Automation(proj);
            }
            SomadSnapshot::PeerHandoffs { handoffs } => {
                let mut proj = PeerHandoffsProjection::default();
                proj.apply_snapshot(handoffs);
                *self = Self::PeerHandoffs(proj);
            }
            SomadSnapshot::Catalog {
                catalog_revision,
                profile_id,
                layout_revision,
                hosts,
                workspaces,
                favorites,
                spaces,
                squads,
                bots,
                vaults,
            } => {
                let mut proj = CatalogProjection {
                    profile_id,
                    layout_revision,
                    favorites,
                    ..CatalogProjection::default()
                };
                proj.apply_snapshot(
                    catalog_revision,
                    hosts,
                    workspaces,
                    spaces,
                    squads,
                    bots,
                    vaults,
                );
                *self = Self::Catalog(proj);
            }
            SomadSnapshot::BotInspector { snapshot } => {
                let mut proj = BotInspectorProjection::default();
                proj.apply_snapshot(snapshot);
                *self = Self::BotInspector(proj);
            }
            SomadSnapshot::RunTrace {
                profile_id,
                target_host_id,
                run_id,
                selection_generation,
                through_run_seq,
                summary,
                retention,
                ..
            } => {
                // Preserve existing RunTrace baseline when updating the same run attempt.
                if let Self::RunTrace(existing) = self
                    && existing.run_id == Some(run_id)
                {
                    existing.apply_snapshot(
                        profile_id,
                        target_host_id,
                        run_id,
                        selection_generation,
                        through_run_seq,
                        summary,
                        retention,
                    );
                } else {
                    let mut proj = RunTraceProjection::default();
                    proj.apply_snapshot(
                        profile_id,
                        target_host_id,
                        run_id,
                        selection_generation,
                        through_run_seq,
                        summary,
                        retention,
                    );
                    *self = Self::RunTrace(proj);
                }
            }
        }
    }

    #[allow(clippy::missing_panics_doc, clippy::too_many_lines)]
    pub fn apply_event(&mut self, sequence: Sequence, event: &SomadEvent) -> bool {
        match self {
            Self::Directory(proj) => {
                proj.apply_event(event);
                true
            }
            Self::Workspace(proj) => {
                proj.apply_event(event);
                true
            }
            Self::Project(proj) => {
                proj.apply_event(event);
                true
            }
            Self::Issue(proj) => {
                proj.apply_event(event);
                true
            }
            Self::RunLog(proj) => {
                let _ = proj.apply_event(event);
                true
            }
            Self::Inbox(proj) => {
                proj.apply_event(event);
                true
            }
            Self::Approvals(proj) => {
                proj.apply_event(event);
                true
            }
            Self::Catalog(proj) => {
                proj.apply_event(sequence, event);
                true
            }
            Self::BotInspector(proj) => {
                let _ = proj.apply_event(event);
                true
            }
            Self::RunTrace(proj) => proj.apply_event(event),
            Self::Thread(proj) => {
                proj.apply_event(sequence, event);
                true
            }
            Self::Automation(proj) => {
                proj.apply_event(event);
                true
            }
            Self::PeerHandoffs(proj) => {
                proj.apply_event(event);
                true
            }
            Self::Empty => true,
        }
    }

    pub fn apply_turn_delta(&mut self, delta: &TurnDeltaFrame) {
        if let Self::Thread(proj) = self {
            proj.apply_turn_delta(delta);
        }
    }
}

/// Scoped composer draft key isolating drafts across account, profile, host, workspace, session, and thread.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopedDraftKey {
    pub account_id: String,
    pub profile_id: Option<uuid::Uuid>,
    pub host_id: HostId,
    pub workspace_id: Option<WorkspaceId>,
    pub session_id: SessionId,
    pub thread_id: ThreadId,
}

impl ScopedDraftKey {
    /// Draft key for a standing 1:1 session.
    pub fn for_standing(
        account_id: impl Into<String>,
        host_id: HostId,
        workspace_id: Option<WorkspaceId>,
        session: &SessionRecord,
    ) -> Self {
        Self {
            account_id: account_id.into(),
            profile_id: None,
            host_id,
            workspace_id,
            session_id: session.session_id,
            thread_id: session.thread_id,
        }
    }

    /// Draft key for a node-verified private project chat binding.
    pub fn for_project_chat(
        account_id: impl Into<String>,
        host_id: HostId,
        binding: &ProjectChatBinding,
    ) -> Self {
        Self {
            account_id: account_id.into(),
            profile_id: None,
            host_id,
            workspace_id: Some(binding.workspace_id),
            session_id: binding.session_id,
            thread_id: binding.thread_id,
        }
    }

    /// Returns a copy of this draft key bound to `profile_id` (`ADR-0012` isolation).
    #[must_use]
    pub fn with_profile(mut self, profile_id: uuid::Uuid) -> Self {
        self.profile_id = Some(profile_id);
        self
    }
}

/// In-memory composer draft store with explicit revocation purge helpers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopedDraftStore {
    drafts: BTreeMap<ScopedDraftKey, String>,
}

impl ScopedDraftStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &ScopedDraftKey) -> Option<&str> {
        self.drafts.get(key).map(String::as_str)
    }

    pub fn set(&mut self, key: ScopedDraftKey, text: String) {
        if text.is_empty() {
            self.drafts.remove(&key);
        } else {
            self.drafts.insert(key, text);
        }
    }

    pub fn remove(&mut self, key: &ScopedDraftKey) -> Option<String> {
        self.drafts.remove(key)
    }

    pub fn len(&self) -> usize {
        self.drafts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.drafts.is_empty()
    }

    pub fn purge_threads(&mut self, thread_ids: &[ThreadId]) {
        self.drafts
            .retain(|k, _| !thread_ids.contains(&k.thread_id));
    }

    pub fn purge_profile(&mut self, profile_id: uuid::Uuid) {
        self.drafts.retain(|k, _| k.profile_id != Some(profile_id));
    }

    pub fn purge_workspace(&mut self, workspace_id: WorkspaceId) {
        self.drafts
            .retain(|k, _| k.workspace_id != Some(workspace_id));
    }

    pub fn clear(&mut self) {
        self.drafts.clear();
    }
}

/// Outcome of applying a live event envelope to a [`SubscriptionProjection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionStep {
    /// Snapshot or event was applied and state updated.
    Applied,
    /// Duplicate or already-applied sequence was ignored.
    Duplicate,
    /// Sparse sequence continuity broke; caller must resubscribe from a snapshot.
    GapResyncNeeded,
}

/// Combines `synapse::replay::SubscriptionStreamState` with a typed [`ProjectionState`].
#[derive(Debug, Clone)]
pub struct SubscriptionProjection {
    stream: SubscriptionStreamState,
    state: ProjectionState,
}

impl Default for SubscriptionProjection {
    fn default() -> Self {
        Self::new()
    }
}

impl SubscriptionProjection {
    pub fn new() -> Self {
        Self::with_cursor(None)
    }

    pub fn with_cursor(initial_cursor: Option<Sequence>) -> Self {
        Self {
            stream: SubscriptionStreamState::new(initial_cursor),
            state: ProjectionState::Empty,
        }
    }

    /// Current typed projection state.
    pub fn state(&self) -> &ProjectionState {
        &self.state
    }

    /// Last durably applied sequence cursor, if any.
    pub fn last_applied(&self) -> Option<Sequence> {
        self.stream.last_applied()
    }

    /// Clears all cached projection state and stream cursor.
    pub fn reset(&mut self) {
        self.stream = SubscriptionStreamState::new(None);
        self.state = ProjectionState::Empty;
    }

    /// Records the `subscribed` acknowledgment (tolerating frames before or after ack).
    pub fn on_subscribed(&mut self, resumed: bool) {
        self.stream.on_subscribed(resumed);
    }

    /// Applies an authoritative snapshot and advances the replay cursor.
    pub fn on_snapshot(&mut self, at_sequence: Option<Sequence>, snapshot: SomadSnapshot) {
        self.stream.on_snapshot(at_sequence);
        self.state.apply_snapshot(snapshot);
    }

    /// Applies a sparse durable event, suppressing duplicates and flagging gaps.
    ///
    /// Returns [`ProjectionStep::GapResyncNeeded`] if no baseline snapshot or
    /// projection state exists yet, preventing the cursor from advancing past
    /// an event that cannot be projected.
    pub fn on_event(
        &mut self,
        previous: Option<Sequence>,
        sequence: Sequence,
        event: &SomadEvent,
    ) -> ProjectionStep {
        if matches!(self.state, ProjectionState::Empty) {
            return ProjectionStep::GapResyncNeeded;
        }
        match self.stream.on_event(previous, sequence) {
            StreamStep::Apply => {
                if self.state.apply_event(sequence, event) {
                    ProjectionStep::Applied
                } else {
                    ProjectionStep::GapResyncNeeded
                }
            }
            StreamStep::Duplicate => ProjectionStep::Duplicate,
            StreamStep::GapResyncNeeded => ProjectionStep::GapResyncNeeded,
        }
    }

    /// Appends an ephemeral credit-gated turn delta (does not advance sequence cursor).
    pub fn on_turn_delta(&mut self, delta: &TurnDeltaFrame) {
        self.state.apply_turn_delta(delta);
    }

    /// Applies an ephemeral `RoomPresenceFrame` without advancing replay cursors.
    pub fn on_room_presence(&mut self, frame: &RoomPresenceFrame) {
        if let ProjectionState::Thread(proj) = &mut self.state {
            proj.apply_room_presence(frame);
        }
    }

    /// Purges cached `Thread` state on `ResyncReason::VisibilityRevoked` (`INV-PAIR-03`).
    pub fn purge_thread_on_visibility_revoked(&mut self) {
        if let ProjectionState::Thread(proj) = &mut self.state {
            proj.purge_on_visibility_revoked();
        }
    }

    /// Quarantines cached `Catalog` entries on disconnect or `VisibilityRevoked`.
    pub fn quarantine_catalog(&mut self) {
        if let ProjectionState::Catalog(proj) = &mut self.state {
            proj.quarantine();
        }
    }
}
