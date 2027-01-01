#![allow(clippy::too_many_lines)]
//! Native GPUI shell for Soma Desktop (`docs/design/soma-clients.md` §§3, 5–8).

use std::time::Duration;

use gpui::prelude::FluentBuilder;
use gpui::{
    App, AppContext, Context, FocusHandle, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Window, div, px,
};
use synapse::ids::{HostId, IssueId};
use synapse::somad::{
    ApprovalDecision, ApprovalState, InboxMutation, RunState, SomadEvent, SomadSnapshot,
};
use synapse::visibility::DocumentScope;

use crate::bridge::{BridgeCommand, BridgeEvent, SomaBridge};
use crate::node::NodeLifecycleState;
use crate::state::{
    AutopilotTab, BuiltinView, ChatDeliveryState, DesktopState, Destination, DocsRoot, DraftKey,
    InboxTab, InfraPage, IssueViewMode, PaletteTarget, PendingDecisionChoice, PendingMoveWarning,
    ProjectCompanionView, QuitFocus, RosterTab, SettingsSection, is_approval_expired,
    is_snooze_active, now_rfc3339_utc, priority_label, project_progress_percent,
};
use crate::tokens::{
    CONTROL_RADIUS_PT, INSPECTOR_WIDTH_PT, MIN_HIT_AREA_PT, PaneLayout, ROW_HEIGHT_PT,
    SHEET_RADIUS_PT, SIDEBAR_WIDTH_PT, SPACE_4, SPACE_8, SPACE_12, SPACE_16, TOOLBAR_HEIGHT_PT,
    TYPE_BODY_PT, TYPE_HEADING_PT, TYPE_META_PT, TYPE_MONO_PT, ThemePalette, color, scaled_pt,
};

/// Drag payload for Board card drag-and-drop across workflow lanes.
#[derive(Clone)]
struct DragIssue {
    issue_id: IssueId,
    base_revision: u64,
    from_status: String,
    label: String,
}

impl Render for DragIssue {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(px(SPACE_8))
            .py(px(SPACE_4))
            .rounded(px(CONTROL_RADIUS_PT))
            .bg(color(0x001f_6feb))
            .text_color(color(0x00ff_ffff))
            .text_size(px(TYPE_META_PT))
            .child(self.label.clone())
    }
}

/// Root GPUI view for Soma Desktop.
pub struct SomaDesktopApp {
    pub state: DesktopState,
    pub bridge: Option<SomaBridge>,
    pub focus_handle: Option<FocusHandle>,
    active_snooze_ids: std::collections::BTreeSet<IssueId>,
    draft_scroll_handle: gpui::ScrollHandle,
    scroll_draft_to_tail: std::cell::Cell<bool>,
}

impl SomaDesktopApp {
    pub fn new(state: DesktopState, bridge: Option<SomaBridge>) -> Self {
        Self {
            state,
            bridge,
            focus_handle: None,
            active_snooze_ids: std::collections::BTreeSet::new(),
            draft_scroll_handle: gpui::ScrollHandle::new(),
            scroll_draft_to_tail: std::cell::Cell::new(false),
        }
    }

    fn open_issue_and_subscribe(&mut self, issue_id: IssueId, from_companion: bool) {
        if let Some(prev) = self.state.inspector_issue_id
            && prev != issue_id
        {
            self.close_detail_and_unsubscribe();
        }
        self.state.open_issue_detail(issue_id, from_companion);
        let _ = self.send_command(BridgeCommand::SubscribeIssue { issue_id });
    }

    fn close_detail_and_unsubscribe(&mut self) {
        if let Some(issue_id) = self.state.inspector_issue_id {
            let _ = self.send_command(BridgeCommand::UnsubscribeIssue { issue_id });
            let run_ids: Vec<_> = self
                .state
                .runs
                .values()
                .filter(|r| r.issue_id == issue_id)
                .map(|r| r.run_id)
                .collect();
            for run_id in run_ids {
                let _ = self.send_command(BridgeCommand::UnsubscribeRunLog { run_id });
            }
        }
        self.state.move_picker = None;
        self.state.move_picker_focus = 0;
        self.state.close_issue_detail();
    }

    /// Drains any pending events from the background `soma-client` bridge without blocking.
    /// Returns `true` if at least one event was applied (so callers can trigger a redraw).
    pub fn drain_bridge_events(&mut self) -> bool {
        let mut changed = false;
        if let Some(bridge) = self.bridge.as_ref() {
            let mut drained = Vec::new();
            while let Ok(evt) = bridge.rx.try_recv() {
                drained.push(evt);
            }
            changed = !drained.is_empty();
            for evt in drained {
                self.apply_bridge_event(evt);
            }
        }
        let now_utc = now_rfc3339_utc();
        let current_snoozed: std::collections::BTreeSet<IssueId> = self
            .state
            .inbox_items
            .values()
            .filter(|i| is_snooze_active(i, &now_utc))
            .map(|i| i.issue_id)
            .collect();
        if current_snoozed != self.active_snooze_ids {
            self.active_snooze_ids = current_snoozed;
            changed = true;
        }
        changed
    }

    fn submit_create_issue(&mut self) {
        let title = self.state.create_issue_title.trim().to_owned();
        let Some(project_id) = self.state.create_issue_project_id else {
            self.state.status_banner = Some("Select a project before creating.".to_owned());
            return;
        };
        let project_matches_workspace = self.state.projects.iter().any(|p| {
            p.project_id == project_id
                && self
                    .state
                    .active_workspace_id
                    .is_none_or(|active_ws| p.workspace_id == active_ws)
        });
        if !project_matches_workspace {
            self.state.status_banner = Some(
                "Selected project is missing or belongs to another workspace — refresh or select a project here."
                    .to_owned(),
            );
            return;
        }
        if title.is_empty() {
            return;
        }
        if !self.state.synced {
            self.state.status_banner =
                Some("Reconnect sync in progress — wait before creating.".to_owned());
            return;
        }
        let is_retry = self.state.create_issue_pending.is_some();
        let command_id = match self.state.create_issue_pending.as_ref() {
            Some(pending) if !pending.unknown_outcome => {
                self.state.status_banner =
                    Some("Issue creation already in flight — wait for reply.".to_owned());
                return;
            }
            Some(pending) if pending.project_id == project_id && pending.title == title => {
                pending.command_id
            }
            Some(_) => {
                self.state.status_banner = Some(
                    "Previous create has unknown outcome — verify before changing draft."
                        .to_owned(),
                );
                return;
            }
            None => soma_client::new_command_id(),
        };
        self.state.create_issue_pending = Some(crate::state::PendingCreateIssue {
            command_id,
            project_id,
            title: title.clone(),
            unknown_outcome: is_retry,
        });
        if let Err(err) = self.send_command(BridgeCommand::CreateIssue {
            command_id,
            project_id,
            title,
            description: String::new(),
            priority: synapse::somad::IssuePriority::Medium,
        }) {
            if is_retry {
                if let Some(pending) = self.state.create_issue_pending.as_mut() {
                    pending.unknown_outcome = true;
                }
            } else {
                self.state.create_issue_pending = None;
            }
            self.state.status_banner = Some(err);
        }
    }

    fn activate_palette_target(&mut self, target: &PaletteTarget) {
        self.close_detail_and_unsubscribe();
        self.state.approval_review.dismiss();
        match *target {
            PaletteTarget::Destination(dest) => {
                if let Destination::Project(pid) = dest
                    && let Some(proj) = self.state.projects.iter().find(|p| p.project_id == pid)
                {
                    if self.state.active_workspace_id != Some(proj.workspace_id) {
                        self.state.selected_doc_id = None;
                    }
                    self.state.active_workspace_id = Some(proj.workspace_id);
                }
                self.state.destination = dest;
            }
            PaletteTarget::Issue {
                project_id,
                issue_id,
            } => {
                if let Some(proj) = self
                    .state
                    .projects
                    .iter()
                    .find(|p| p.project_id == project_id)
                {
                    if self.state.active_workspace_id != Some(proj.workspace_id) {
                        self.state.selected_doc_id = None;
                    }
                    self.state.active_workspace_id = Some(proj.workspace_id);
                }
                self.state.destination = Destination::Project(project_id);
                self.open_issue_and_subscribe(issue_id, true);
            }
            PaletteTarget::Doc { doc_id } => {
                if let Some(doc) = self.state.docs.iter().find(|d| d.doc_id == doc_id) {
                    self.state.docs_root = match &doc.scope {
                        DocumentScope::Mounted { .. } => DocsRoot::MountedDirs,
                        DocumentScope::Workspace { .. } => DocsRoot::WorkspaceDocs,
                    };
                }
                self.state.destination = Destination::DocsVaults;
                self.state.selected_doc_id = Some(doc_id);
                let _ = self.send_command(BridgeCommand::LoadDoc {
                    doc_id,
                    workspace_id: self.state.active_workspace_id,
                });
            }
            PaletteTarget::Bot { bot_id } => {
                self.state.destination = Destination::AgentsSquads;
                self.state.roster_tab = RosterTab::Agents;
                self.state.selected_bot_id = Some(bot_id);
            }
        }
        self.state.show_command_palette = false;
        self.state.command_query.clear();
        self.state.command_focus = 0;
    }

    fn send_command(&self, cmd: BridgeCommand) -> Result<(), String> {
        self.bridge
            .as_ref()
            .ok_or_else(|| "Not connected to local Soma Node".to_owned())?
            .send(cmd)
    }

    fn recompute_active_runs(_: &mut Self) {
        // Issue-scoped snapshots do not cover the whole node; keep `active_run_count = None`
        // until an authoritative node-wide census exists so managed quit stays safe.
        let _ = RunState::Running;
    }

    #[allow(clippy::too_many_lines)]
    fn apply_bridge_event(&mut self, evt: BridgeEvent) {
        match evt {
            BridgeEvent::Lifecycle(node) => {
                self.state.node = node;
            }
            BridgeEvent::SyncSnapshot {
                hosts,
                bots,
                workspaces,
                projects,
                workflows,
                issues,
                inbox_items,
                approvals,
                squads,
                autopilots,
                sessions,
                project_chats,
                mounts,
                docs,
                engram_available,
                engram_note,
            } => {
                self.state.peer_count = hosts.len().saturating_sub(1);
                self.state.hosts = hosts;
                self.state.bots = bots;
                if self.state.active_workspace_id.is_none() {
                    self.state.active_workspace_id = workspaces.first().map(|w| w.workspace_id);
                }
                self.state.workspaces = workspaces;
                self.state.projects = projects;
                self.state.workflows = workflows.into_iter().map(|w| (w.project_id, w)).collect();
                if !issues.is_empty() || self.state.issues.is_empty() {
                    self.state.issues = issues.into_iter().map(|i| (i.issue_id, i)).collect();
                }
                if !inbox_items.is_empty() || self.state.inbox_items.is_empty() {
                    self.state.inbox_items =
                        inbox_items.into_iter().map(|i| (i.issue_id, i)).collect();
                }
                if !approvals.is_empty() || self.state.approvals.is_empty() {
                    for a in &approvals {
                        self.state.approval_review.reconcile(a.approval_id);
                    }
                    self.state.approvals =
                        approvals.into_iter().map(|a| (a.approval_id, a)).collect();
                }
                self.state.squads = squads;
                self.state.autopilots = autopilots;
                if self.state.active_session_id.is_none() {
                    self.state.active_session_id = sessions.first().map(|s| s.session_id);
                }
                self.state.sessions = sessions;
                self.state.project_chats = project_chats;
                self.state.mounts = mounts;
                self.state.docs = docs;
                self.state.engram_available = engram_available;
                self.state.engram_status_note = engram_note;
                self.state.synced = true;
                "Synced just now".clone_into(&mut self.state.last_synced_label);
            }
            BridgeEvent::LiveSnapshot(snapshot) => self.apply_live_snapshot(snapshot),
            BridgeEvent::RunLogSnapshot {
                run,
                lines,
                evicted_through,
            } => {
                let run_id = run.run_id;
                self.state.runs.insert(run_id, run);
                Self::recompute_active_runs(self);
                let buf = self.state.run_logs.entry(run_id).or_default();
                buf.replace_snapshot(lines, evicted_through);
            }
            BridgeEvent::TransitionPreview {
                epoch,
                issue_id,
                base_revision,
                from_status,
                to_status,
                starts_run,
                allowed,
                reason,
            } => {
                let current_epoch = self.bridge.as_ref().map_or(epoch, SomaBridge::epoch);
                if epoch != current_epoch {
                    self.state.pending_move_warning = None;
                    self.state.status_banner =
                        Some("Connection resynced — please choose a move again.".to_owned());
                    return;
                }
                let current_rev = self.state.issues.get(&issue_id).map(|i| i.revision);
                let current_status = self.state.issues.get(&issue_id).map(|i| i.status.as_str());
                if current_rev != Some(base_revision)
                    || current_status != Some(from_status.as_str())
                {
                    self.state.pending_move_warning = None;
                    self.state.status_banner = Some(
                        "Issue changed since you clicked — please review and choose a move again."
                            .to_owned(),
                    );
                } else if !allowed {
                    self.state.pending_move_warning = None;
                    self.state.status_banner = Some(format!(
                        "Cannot move issue to `{to_status}`: {}",
                        reason.unwrap_or_else(|| "transition rejected by server".to_owned())
                    ));
                } else if starts_run {
                    self.state.status_banner = None;
                    let key_label = self
                        .state
                        .issues
                        .get(&issue_id)
                        .map_or("issue", |i| i.key.as_str());
                    let extra = reason.map_or_else(String::new, |r| format!(" ({r})"));
                    self.state.pending_move_warning = Some(PendingMoveWarning {
                        epoch,
                        issue_id,
                        base_revision,
                        to_status: to_status.clone(),
                        message: format!(
                            "Moving {key_label} to `{to_status}` will start an agent run{extra}."
                        ),
                    });
                } else {
                    self.state.status_banner = None;
                    self.state.pending_move_warning = None;
                    let _ = self.send_command(BridgeCommand::TransitionIssue {
                        command_id: soma_client::new_command_id(),
                        issue_id,
                        base_revision,
                        to_status,
                    });
                }
            }
            BridgeEvent::DocLoaded { doc } => {
                if self.state.selected_doc_id == Some(doc.doc_id) {
                    let body = format!(
                        "Title: {}\nDoc ID: {}\nRevision: {}\nScope: {:?}\nUpdated: {}\n\n(Gateway doc summary loaded via Engram doc gateway.)",
                        doc.title,
                        doc.doc_id,
                        doc.revision,
                        doc.scope,
                        doc.updated_at.as_str()
                    );
                    self.state.doc_cache.insert(doc.doc_id, body);
                }
            }
            BridgeEvent::LiveEvent(ev) => match ev {
                SomadEvent::IssueUpdated { issue } => {
                    self.state.issues.insert(issue.issue_id, issue);
                }
                SomadEvent::CommentAdded { comment } => {
                    let list = self.state.comments.entry(comment.issue_id).or_default();
                    if !list.iter().any(|c| c.comment_id == comment.comment_id) {
                        list.push(comment);
                    }
                }
                SomadEvent::RunUpdated { run } => {
                    self.state.runs.insert(run.run_id, run);
                    Self::recompute_active_runs(self);
                }
                SomadEvent::RunLogAppended { line } => {
                    self.state
                        .run_logs
                        .entry(line.run_id)
                        .or_default()
                        .push(line);
                }
                SomadEvent::InboxUpdated { item } => {
                    self.state.inbox_items.insert(item.issue_id, item);
                }
                SomadEvent::ApprovalUpdated { approval } => {
                    self.state.approval_review.reconcile(approval.approval_id);
                    self.state.approvals.insert(approval.approval_id, approval);
                }
                SomadEvent::HostUpdated { host } => {
                    if let Some(slot) = self
                        .state
                        .hosts
                        .iter_mut()
                        .find(|h| h.host_id == host.host_id)
                    {
                        *slot = host;
                    } else {
                        self.state.hosts.push(host);
                    }
                    self.state.peer_count = self.state.hosts.len().saturating_sub(1);
                }
                SomadEvent::BotUpdated { bot } => {
                    if let Some(slot) = self.state.bots.iter_mut().find(|b| b.bot_id == bot.bot_id)
                    {
                        *slot = bot;
                    } else {
                        self.state.bots.push(bot);
                    }
                }
                SomadEvent::ProjectUpdated { project } => {
                    self.state.sync_project_chat_from_record(&project);
                    if let Some(slot) = self
                        .state
                        .projects
                        .iter_mut()
                        .find(|p| p.project_id == project.project_id)
                    {
                        *slot = project;
                    } else {
                        self.state.projects.push(project);
                    }
                }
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
                    let turns = self.state.thread_turns.entry(thread_id).or_default();
                    if !turns
                        .iter()
                        .any(|t| t.turn_id == turn_id && t.item_id == item_id)
                    {
                        let created_at =
                            synapse::ids::Timestamp::parse(&crate::state::now_rfc3339_utc())
                                .unwrap_or_else(|_| {
                                    synapse::ids::Timestamp::parse("1970-01-01T00:00:00Z")
                                        .expect("epoch")
                                });
                        turns.push(synapse::somad::TurnRecord {
                            turn_id,
                            thread_id,
                            item_id,
                            origin,
                            text,
                            sequence: synapse::ids::Sequence(0),
                            created_at,
                            roster_revision,
                            conf_audience,
                            mentions,
                            reply_to_turn_id,
                            dispatch_override,
                            sender_host_id,
                            sender_device_id,
                        });
                    }
                }
                SomadEvent::CatalogUpdated { .. }
                | SomadEvent::CatalogEntryRemoved { .. }
                | SomadEvent::TeamMoved { .. } => {
                    let ws_label = self
                        .state
                        .active_workspace_id
                        .and_then(|wid| {
                            self.state
                                .workspaces
                                .iter()
                                .find(|w| w.workspace_id == wid)
                                .map(|w| w.slug.as_str())
                        })
                        .unwrap_or("default");
                    let prev_rows = self.state.ps.build_sidebar_rows(ws_label);
                    self.state
                        .ps
                        .catalog
                        .apply_event(synapse::ids::Sequence(0), &ev);
                    let new_rows = self.state.ps.build_sidebar_rows(ws_label);
                    self.state
                        .ps
                        .restore_focus_after_update(&prev_rows, &new_rows);
                }
                SomadEvent::BotInspectorUpdated { .. } => {
                    let _ = self.state.ps.bot_inspector.apply_event(&ev);
                }
                SomadEvent::RoutingReceiptUpdated { receipt }
                    if !self.state.ps.fence.receipts_hidden =>
                {
                    if let Some(existing) = self
                        .state
                        .ps
                        .routing_receipts
                        .iter_mut()
                        .find(|r| r.receipt_id == receipt.receipt_id)
                    {
                        *existing = receipt;
                    } else {
                        self.state.ps.routing_receipts.push(receipt);
                    }
                }
                _ => {}
            },
            BridgeEvent::ApprovalDecided { approval } => {
                self.state.approval_review.reconcile(approval.approval_id);
                self.state.approvals.insert(approval.approval_id, approval);
                self.state.status_banner = None;
            }
            BridgeEvent::ApprovalDecisionFailed { error, .. } => {
                // Keep the single-flight lock held across dismissal until an authoritative
                // refresh (`ApprovalDecided` / `ApprovalUpdated` / `LiveSnapshot`) reconciles it.
                self.state.approval_review.last_error = Some(error);
            }
            BridgeEvent::ChatAccepted { command_id, .. } => {
                let matched = self.state.chat_delivery.iter().find_map(|(k, v)| match v {
                    ChatDeliveryState::Sending { command_id: c, .. } if *c == command_id => {
                        Some(k.clone())
                    }
                    _ => None,
                });
                if let Some(key) = matched {
                    self.state.record_chat_delivered(&key, command_id);
                }
            }
            BridgeEvent::ChatFailed {
                command_id,
                error,
                unknown_outcome,
                ..
            } => {
                let matched = self.state.chat_delivery.iter().find_map(|(k, v)| match v {
                    ChatDeliveryState::Sending { command_id: c, .. } if *c == command_id => {
                        Some(k.clone())
                    }
                    _ => None,
                });
                if let Some(key) = matched {
                    if unknown_outcome {
                        self.state
                            .record_chat_unknown_receipt(&key, command_id, error);
                    } else {
                        self.state.chat_delivery.insert(
                            key,
                            ChatDeliveryState::Failed {
                                command_id,
                                reason: error,
                            },
                        );
                    }
                }
            }
            BridgeEvent::CreateIssueSucceeded {
                command_id, issue, ..
            } => {
                if self
                    .state
                    .issues
                    .get(&issue.issue_id)
                    .is_none_or(|cur| issue.revision >= cur.revision)
                {
                    self.state.issues.insert(issue.issue_id, issue);
                }
                if let Some(pending) = self.state.create_issue_pending.as_ref()
                    && pending.command_id == command_id
                {
                    let matches_open_draft = self.state.show_create_issue
                        && self.state.create_issue_project_id == Some(pending.project_id)
                        && self.state.create_issue_title.trim() == pending.title;
                    self.state.create_issue_pending = None;
                    if matches_open_draft {
                        self.state.show_create_issue = false;
                        self.state.create_issue_title.clear();
                        self.state.create_issue_project_id = None;
                        self.state.status_banner = None;
                    }
                }
            }
            BridgeEvent::CreateIssueFailed {
                command_id,
                error,
                unknown_outcome,
                not_sent,
            } => {
                if let Some(pending) = self.state.create_issue_pending.as_mut()
                    && pending.command_id == command_id
                {
                    if unknown_outcome {
                        pending.unknown_outcome = true;
                    } else if not_sent && pending.unknown_outcome {
                        // Preserve unresolved ID from an earlier attempt that may have committed.
                    } else {
                        self.state.create_issue_pending = None;
                    }
                }
                let kind = if unknown_outcome {
                    "outcome unknown — verify before retrying"
                } else if not_sent {
                    "not sent while resyncing"
                } else {
                    "rejected by server"
                };
                self.state.status_banner = Some(format!("Create issue failed ({kind}): {error}"));
            }
            BridgeEvent::Reconnecting { attempt, reason } => {
                self.state.synced = false;
                self.state.pending_move_warning = None;
                self.state.move_picker = None;
                self.state.move_picker_focus = 0;
                if let Some(ownership) = self.state.node.ownership() {
                    self.state.node = NodeLifecycleState::Disconnected {
                        ownership,
                        last_synced_label: self.state.last_synced_label.clone(),
                        reason: format!("Reconnecting (attempt {attempt}): {reason}"),
                    };
                }
            }
            BridgeEvent::Reconnected(hello) => {
                self.state.synced = false;
                self.state.pending_move_warning = None;
                self.state.move_picker = None;
                self.state.move_picker_focus = 0;
                let (ownership, socket_path, pid) = match &self.state.node {
                    NodeLifecycleState::Connected {
                        ownership,
                        socket_path,
                        pid,
                        ..
                    } => (*ownership, socket_path.clone(), *pid),
                    NodeLifecycleState::Disconnected { ownership, .. } => {
                        (*ownership, std::path::PathBuf::new(), None)
                    }
                    _ => (
                        crate::node::NodeOwnership::ExternalService,
                        std::path::PathBuf::new(),
                        None,
                    ),
                };
                self.state.node = NodeLifecycleState::Connected {
                    ownership,
                    node_name: hello.server.server_name.to_string(),
                    protocol_version: hello.protocol_version,
                    socket_path,
                    pid,
                };
                "Reconnected".clone_into(&mut self.state.last_synced_label);
                self.state.status_banner = None;
            }
            BridgeEvent::ProfilesLoaded {
                profiles,
                all_spaces,
            } => {
                if self.state.ps.active_profile_id.is_none() {
                    self.state.ps.active_profile_id = profiles.first().map(|p| p.profile_id);
                }
                self.state.ps.profiles = profiles;
                self.state.ps.all_spaces = all_spaces;
            }
            BridgeEvent::CatalogResnapshot {
                fence_epoch,
                snapshot,
            } => {
                if let SomadSnapshot::Catalog {
                    profile_id,
                    hosts,
                    bots,
                    ..
                } = &snapshot
                {
                    if let (Some(active_pid), Some(snap_pid)) =
                        (self.state.ps.active_profile_id, *profile_id)
                        && active_pid != snap_pid
                    {
                        return;
                    }
                    let visible_bots: Vec<_> = bots.iter().map(|b| (b.host_id, b.bot_id)).collect();
                    if self
                        .state
                        .ps
                        .fence
                        .accept_resnapshot(fence_epoch, hosts, &visible_bots)
                    {
                        self.apply_live_snapshot(snapshot);
                        let (revoked_bots, revoked_threads) =
                            self.state.ps.fence.take_confirmed_revoked();
                        for (hid, bid) in revoked_bots {
                            self.state.ps.catalog.bots.remove(&(hid, bid));
                        }
                        self.state
                            .drafts
                            .retain(|k, _| !revoked_threads.contains(&k.thread_id));
                        if !self.state.ps.fence.quarantine_active
                            && !self.state.ps.fence.sends_suspended
                        {
                            self.state.synced = true;
                        }
                        let pending_bots: Vec<_> = self
                            .state
                            .ps
                            .fence
                            .quarantined_targets
                            .iter()
                            .copied()
                            .collect();
                        let profile_id = self.state.ps.active_profile_id;
                        for (host_id, bot_id) in pending_bots {
                            let _ = self.send_command(BridgeCommand::RevalidateBot {
                                profile_id,
                                host_id,
                                bot_id,
                                fence_epoch,
                            });
                        }
                    }
                }
            }
            BridgeEvent::BotRevalidated {
                fence_epoch,
                host_id,
                bot_id,
                authorized,
            } => {
                if let Some(still_authorized) = authorized
                    && self.state.ps.fence.record_bot_revalidation(
                        fence_epoch,
                        host_id,
                        bot_id,
                        still_authorized,
                    )
                {
                    let (revoked_bots, _revoked_threads) =
                        self.state.ps.fence.take_confirmed_revoked();
                    for (hid, bid) in revoked_bots {
                        self.state.ps.catalog.bots.remove(&(hid, bid));
                    }
                    if !self.state.ps.fence.quarantine_active
                        && !self.state.ps.fence.sends_suspended
                    {
                        self.state.synced = true;
                    }
                }
            }
            BridgeEvent::ThreadRevalidated {
                fence_epoch,
                thread_id,
                authorized,
            } => {
                if let Some(still_authorized) = authorized
                    && self.state.ps.fence.record_thread_revalidation(
                        fence_epoch,
                        thread_id,
                        still_authorized,
                    )
                {
                    let (_revoked_bots, revoked_threads) =
                        self.state.ps.fence.take_confirmed_revoked();
                    if !revoked_threads.is_empty() {
                        self.state
                            .drafts
                            .retain(|k, _| !revoked_threads.contains(&k.thread_id));
                        self.state
                            .chat_delivery
                            .retain(|k, _| !revoked_threads.contains(&k.thread_id));
                        self.state
                            .sessions
                            .retain(|s| !revoked_threads.contains(&s.thread_id));
                        self.state
                            .project_chats
                            .retain(|_, (_, s)| !revoked_threads.contains(&s.thread_id));
                        for tid in &revoked_threads {
                            self.state.thread_turns.remove(tid);
                        }
                    }
                    if !self.state.ps.fence.quarantine_active
                        && !self.state.ps.fence.sends_suspended
                    {
                        self.state.synced = true;
                    }
                }
            }
            BridgeEvent::StateReset => {
                self.state.reset_for_identity_change(
                    "Host identity or policy changed — all cached state cleared and resyncing.",
                );
                self.state.status_banner = Some(
                    "Host identity changed — cleared previous host data; resyncing.".to_owned(),
                );
            }
            BridgeEvent::VisibilityRevoked => {
                if !self.state.ps.catalog.hosts.is_empty() || !self.state.ps.profiles.is_empty() {
                    let bots: Vec<(synapse::ids::HostId, synapse::ids::BotId)> =
                        self.state.ps.catalog.bots.keys().copied().collect();
                    let mut thread_set: std::collections::BTreeSet<synapse::ids::ThreadId> =
                        self.state.drafts.keys().map(|k| k.thread_id).collect();
                    thread_set.extend(self.state.sessions.iter().map(|s| s.thread_id));
                    thread_set.extend(self.state.project_chats.values().map(|(_, s)| s.thread_id));
                    thread_set.extend(self.state.thread_turns.keys().copied());
                    let draft_threads: Vec<synapse::ids::ThreadId> =
                        thread_set.into_iter().collect();
                    let fence_epoch = self
                        .state
                        .ps
                        .fence
                        .begin_revocation(bots, draft_threads.clone());
                    self.state.ps.catalog.quarantine();
                    self.state.ps.bot_inspector.quarantine();
                    self.state.ps.bot_assigned_tasks = None;
                    self.state.ps.team_assignments = None;
                    self.state.ps.routing_receipts.clear();
                    self.state.ps.node_panel = None;
                    self.state.ps.bot_config = None;
                    self.state.ps.bot_harness_config = None;
                    self.state.synced = false;
                    self.state.status_banner = Some(
                        "Access changed — verifying permissions; drafts quarantined".to_owned(),
                    );
                    let _ = self.send_command(BridgeCommand::ResubscribeCatalog {
                        profile_id: self.state.ps.active_profile_id,
                        fence_epoch,
                    });
                    for tid in draft_threads {
                        let _ = self.send_command(BridgeCommand::RevalidateThread {
                            thread_id: tid,
                            fence_epoch,
                        });
                    }
                } else {
                    self.state
                        .purge_all_docs_for_policy_change(self.state.policy_generation);
                    let _ = self.send_command(BridgeCommand::Resync);
                }
            }
            BridgeEvent::Error(err) => {
                self.state.status_banner = Some(err);
            }
        }
    }

    fn apply_live_snapshot(&mut self, snapshot: SomadSnapshot) {
        match snapshot {
            SomadSnapshot::Directory { hosts, bots } => {
                self.state.peer_count = hosts.len().saturating_sub(1);
                self.state.hosts = hosts;
                self.state.bots = bots;
            }
            SomadSnapshot::Project {
                project,
                workflow,
                issues,
            } => {
                self.state.sync_project_chat_from_record(&project);
                if let Some(slot) = self
                    .state
                    .projects
                    .iter_mut()
                    .find(|p| p.project_id == project.project_id)
                {
                    *slot = project;
                } else {
                    self.state.projects.push(project);
                }
                self.state.workflows.insert(workflow.project_id, workflow);
                for issue in issues {
                    self.state.issues.insert(issue.issue_id, issue);
                }
            }
            SomadSnapshot::Issue {
                issue,
                comments,
                runs,
            } => {
                let issue_id = issue.issue_id;
                self.state.issues.insert(issue_id, issue);
                self.state.comments.insert(issue_id, comments);
                for run in runs {
                    self.state.runs.insert(run.run_id, run);
                }
                Self::recompute_active_runs(self);
            }
            SomadSnapshot::RunLog {
                run,
                lines,
                evicted_through,
            } => {
                let run_id = run.run_id;
                self.state.runs.insert(run_id, run);
                Self::recompute_active_runs(self);
                let buf = self.state.run_logs.entry(run_id).or_default();
                buf.replace_snapshot(lines, evicted_through);
            }
            SomadSnapshot::Inbox { items } => {
                self.state.inbox_items = items.into_iter().map(|i| (i.issue_id, i)).collect();
            }
            SomadSnapshot::Approvals { approvals } => {
                for a in &approvals {
                    self.state.approval_review.reconcile(a.approval_id);
                }
                self.state.approvals = approvals.into_iter().map(|a| (a.approval_id, a)).collect();
            }
            SomadSnapshot::Thread { session, turns, .. } => {
                let entry = self
                    .state
                    .thread_turns
                    .entry(session.thread_id)
                    .or_default();
                for turn in turns {
                    if !entry
                        .iter()
                        .any(|t| t.turn_id == turn.turn_id && t.item_id == turn.item_id)
                    {
                        entry.push(turn);
                    }
                }
                if matches!(session.kind, synapse::somad::SessionKind::Standing { .. })
                    && !self
                        .state
                        .sessions
                        .iter()
                        .any(|s| s.session_id == session.session_id)
                {
                    self.state.sessions.push(session);
                }
            }
            SomadSnapshot::Catalog {
                catalog_revision,
                profile_id,
                layout_revision,
                favorites,
                hosts,
                workspaces,
                spaces,
                squads,
                bots,
                vaults,
            } => {
                if let (Some(active_pid), Some(snap_pid)) =
                    (self.state.ps.active_profile_id, profile_id)
                    && active_pid != snap_pid
                {
                    return;
                }
                if let Some(pid) = profile_id {
                    self.state.ps.catalog.profile_id = Some(pid);
                    if self.state.ps.active_profile_id.is_none() {
                        self.state.ps.active_profile_id = Some(pid);
                    }
                }
                self.state.ps.catalog.layout_revision = layout_revision;
                self.state.ps.layout_revision = layout_revision;
                self.state.ps.catalog.favorites = favorites;
                self.state.ps.catalog.apply_snapshot(
                    catalog_revision,
                    hosts,
                    workspaces,
                    spaces,
                    squads,
                    bots,
                    vaults,
                );
                if self.state.ps.active_space_id.is_none() {
                    self.state.ps.active_space_id = self
                        .state
                        .ps
                        .spaces_for_active_profile()
                        .first()
                        .map(|s| s.space_id);
                }
            }
            SomadSnapshot::BotInspector { snapshot } => {
                self.state.ps.bot_inspector.apply_snapshot(snapshot);
            }
            _ => {}
        }
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;

        if mods.platform {
            match key {
                "k" => {
                    self.state.show_command_palette = !self.state.show_command_palette;
                    if self.state.show_command_palette {
                        self.state.command_query.clear();
                        self.state.command_focus = 0;
                    }
                    self.state.show_help_overlay = false;
                    cx.notify();
                    return;
                }
                "b" if mods.alt => {
                    self.state.inspector_open = !self.state.inspector_open;
                    if !self.state.inspector_open {
                        self.state.move_picker = None;
                        self.state.move_picker_focus = 0;
                    }
                    cx.notify();
                    return;
                }
                "b" => {
                    self.state.sidebar_collapsed = !self.state.sidebar_collapsed;
                    cx.notify();
                    return;
                }
                "/" => {
                    self.state.show_help_overlay = !self.state.show_help_overlay;
                    self.state.show_command_palette = false;
                    cx.notify();
                    return;
                }
                "q" => {
                    if self.state.should_prompt_on_quit() {
                        self.state.show_quit_sheet = true;
                        self.state.quit_focus = QuitFocus::Cancel;
                        cx.notify();
                        return;
                    }
                    cx.quit();
                    return;
                }
                "enter"
                    if !self.state.show_command_palette
                        && !self.state.show_help_overlay
                        && !self.state.show_quit_sheet
                        && !self.state.show_create_issue
                        && self.state.move_picker.is_none()
                        && self.state.pending_move_warning.is_none()
                        && !self.state.log_search_focused
                        && self.state.approval_review.open_approval_id.is_none()
                        && self.state.active_chat_target().is_some() =>
                {
                    if let Some((draft_key, thread_id)) = self.state.active_chat_target() {
                        let text = self.state.draft_for(&draft_key).to_owned();
                        if !text.is_empty() && self.state.synced {
                            if let Some(command_id) = self.state.begin_chat_send(draft_key.clone())
                            {
                                if let Err(err) =
                                    self.send_command(BridgeCommand::SendChatMessage {
                                        command_id,
                                        thread_id,
                                        text,
                                    })
                                {
                                    self.state
                                        .record_chat_unknown_receipt(&draft_key, command_id, err);
                                }
                            } else {
                                self.state.status_banner = Some(
                                    "Wait for pending send or reconcile unknown delivery before resending edited text."
                                        .to_owned(),
                                );
                            }
                            cx.notify();
                        }
                    }
                    return;
                }
                _ => {}
            }
        }

        if key == "tab" && self.state.show_quit_sheet {
            self.state.quit_focus = match self.state.quit_focus {
                QuitFocus::Cancel => QuitFocus::DetachKeepRunning,
                _ => QuitFocus::Cancel,
            };
            cx.notify();
            return;
        }

        if key == "enter" && self.state.show_quit_sheet {
            match self.state.quit_focus {
                QuitFocus::Cancel => {
                    self.state.show_quit_sheet = false;
                    cx.notify();
                }
                QuitFocus::DetachKeepRunning => {
                    if let Some(b) = self.bridge.as_mut() {
                        b.detach_managed();
                    }
                    cx.quit();
                }
                QuitFocus::StopInterruptRuns => {
                    if let Some(b) = self.bridge.as_mut() {
                        b.stop_managed();
                    }
                    cx.quit();
                }
            }
            return;
        }

        if key == "tab"
            && !self.state.show_command_palette
            && !self.state.show_help_overlay
            && !self.state.show_quit_sheet
            && self.state.approval_review.open_approval_id.is_some()
        {
            self.state.approval_review.focus = if self.state.approval_review.confirming.is_some() {
                match self.state.approval_review.focus {
                    crate::state::ApprovalFocus::ConfirmBack => {
                        crate::state::ApprovalFocus::ConfirmSubmit
                    }
                    _ => crate::state::ApprovalFocus::ConfirmBack,
                }
            } else {
                match self.state.approval_review.focus {
                    crate::state::ApprovalFocus::NeutralDefer => {
                        crate::state::ApprovalFocus::ApproveButton
                    }
                    crate::state::ApprovalFocus::ApproveButton => {
                        crate::state::ApprovalFocus::DenyButton
                    }
                    _ => crate::state::ApprovalFocus::NeutralDefer,
                }
            };
            cx.notify();
            return;
        }

        if key == "enter"
            && !event.is_held
            && !self.state.show_command_palette
            && !self.state.show_help_overlay
            && !self.state.show_quit_sheet
            && let Some(open_id) = self.state.approval_review.open_approval_id
            && let Some(approval) = self.state.approvals.get(&open_id).cloned()
        {
            match self.state.approval_review.focus {
                crate::state::ApprovalFocus::NeutralDefer => {
                    self.state.approval_review.dismiss();
                }
                crate::state::ApprovalFocus::ApproveButton => {
                    self.state
                        .approval_review
                        .begin_confirm(&approval, PendingDecisionChoice::Approve);
                }
                crate::state::ApprovalFocus::DenyButton => {
                    self.state
                        .approval_review
                        .begin_confirm(&approval, PendingDecisionChoice::Deny);
                }
                crate::state::ApprovalFocus::ConfirmBack => {
                    self.state.approval_review.confirming = None;
                    self.state.approval_review.focus = crate::state::ApprovalFocus::NeutralDefer;
                }
                crate::state::ApprovalFocus::ConfirmSubmit => {
                    if !self.state.synced {
                        self.state.approval_review.last_error =
                            Some("Reconnect sync in progress — wait before deciding.".to_owned());
                    } else if let Some((command_id, decision_choice)) =
                        self.state.approval_review.submit(&approval, true)
                    {
                        let decision = match decision_choice {
                            PendingDecisionChoice::Approve => ApprovalDecision::Approve,
                            PendingDecisionChoice::Deny => ApprovalDecision::Deny,
                        };
                        if let Err(err) = self.send_command(BridgeCommand::DecideApproval {
                            command_id,
                            approval_id: approval.approval_id,
                            base_revision: approval.revision,
                            decision,
                        }) {
                            self.state.approval_review.reconcile(approval.approval_id);
                            self.state.approval_review.last_error = Some(err);
                        }
                    }
                }
            }
            cx.notify();
            return;
        }

        if key == "escape" {
            if self.state.show_quit_sheet {
                self.state.show_quit_sheet = false;
            } else if self.state.show_command_palette {
                self.state.show_command_palette = false;
            } else if self.state.show_help_overlay {
                self.state.show_help_overlay = false;
            } else if self.state.show_create_issue {
                self.state.show_create_issue = false;
                self.state.create_issue_title.clear();
                self.state.create_issue_project_id = None;
            } else if self.state.approval_review.open_approval_id.is_some() {
                self.state.approval_review.dismiss();
            } else if self.state.pending_move_warning.is_some() {
                self.state.pending_move_warning = None;
            } else if self.state.move_picker.is_some() {
                self.state.move_picker = None;
            } else if self.state.log_search_focused {
                self.state.log_search_focused = false;
            } else if self.state.compose_focused {
                self.state.compose_focused = false;
            } else if self.state.inspector_issue_id.is_some() {
                self.close_detail_and_unsubscribe();
            }
            cx.notify();
            return;
        }

        if !mods.platform && !mods.control && self.state.show_command_palette {
            let matches = self.state.search_command_palette(&self.state.command_query);
            let visible_len = matches.len().min(8);
            match key {
                "tab" if mods.shift => {
                    if visible_len > 0 {
                        self.state.command_focus =
                            (self.state.command_focus + visible_len - 1) % visible_len;
                    }
                    cx.notify();
                    return;
                }
                "tab" | "down" => {
                    if visible_len > 0 {
                        self.state.command_focus = (self.state.command_focus + 1) % visible_len;
                    }
                    cx.notify();
                    return;
                }
                "up" => {
                    if visible_len > 0 {
                        self.state.command_focus =
                            (self.state.command_focus + visible_len - 1) % visible_len;
                    }
                    cx.notify();
                    return;
                }
                "enter" if !event.is_held => {
                    let idx = self.state.command_focus.min(visible_len.saturating_sub(1));
                    if let Some((_, _, target)) = matches.into_iter().nth(idx) {
                        self.activate_palette_target(&target);
                    }
                    cx.notify();
                    return;
                }
                "backspace" => {
                    self.state.command_query.pop();
                    self.state.command_focus = 0;
                    cx.notify();
                    return;
                }
                _ => {
                    if let Some(ch) = event.keystroke.key_char.as_deref() {
                        self.state.command_query.push_str(ch);
                        self.state.command_focus = 0;
                        cx.notify();
                        return;
                    }
                    return;
                }
            }
        }

        if !mods.platform
            && !mods.control
            && !self.state.show_help_overlay
            && !self.state.show_quit_sheet
            && self.state.show_create_issue
        {
            if key == "tab" || key == "right" || key == "down" || key == "left" || key == "up" {
                let active_ws = self.state.active_workspace_id;
                let matching: Vec<_> = self
                    .state
                    .projects
                    .iter()
                    .filter(|p| active_ws.is_none() || Some(p.workspace_id) == active_ws)
                    .map(|p| p.project_id)
                    .collect();
                if !matching.is_empty() {
                    let forward = (key == "tab" && !mods.shift) || key == "right" || key == "down";
                    let cur = self
                        .state
                        .create_issue_project_id
                        .and_then(|pid| matching.iter().position(|id| *id == pid));
                    let next_idx = match (cur, forward) {
                        (None, true) => 0,
                        (None, false) => matching.len() - 1,
                        (Some(i), true) => (i + 1) % matching.len(),
                        (Some(i), false) => (i + matching.len() - 1) % matching.len(),
                    };
                    self.state.create_issue_project_id = Some(matching[next_idx]);
                }
                cx.notify();
                return;
            }
            if key == "backspace" {
                self.state.create_issue_title.pop();
                cx.notify();
                return;
            }
            if key == "enter" && !event.is_held {
                self.submit_create_issue();
                cx.notify();
                return;
            }
            if let Some(ch) = event.keystroke.key_char.as_deref() {
                self.state.create_issue_title.push_str(ch);
                cx.notify();
                return;
            }
            return;
        }

        if !mods.platform
            && !mods.control
            && !self.state.show_command_palette
            && !self.state.show_help_overlay
            && !self.state.show_quit_sheet
            && self.state.approval_review.open_approval_id.is_none()
            && let Some((issue_id, base_revision, from_status)) = self.state.move_picker.clone()
        {
            let allowed = self.state.allowed_transitions(issue_id);
            let total_choices = allowed.len() + 1;
            match key {
                "tab" if mods.shift => {
                    self.state.move_picker_focus =
                        (self.state.move_picker_focus + total_choices - 1) % total_choices;
                }
                "tab" | "right" | "down" => {
                    self.state.move_picker_focus =
                        (self.state.move_picker_focus + 1) % total_choices;
                }
                "left" | "up" => {
                    self.state.move_picker_focus =
                        (self.state.move_picker_focus + total_choices - 1) % total_choices;
                }
                "enter" if !event.is_held => {
                    let focus = self.state.move_picker_focus;
                    self.state.move_picker = None;
                    self.state.move_picker_focus = 0;
                    if focus > 0
                        && let Some((target, _, _)) = allowed.get(focus - 1)
                    {
                        let _ = self.send_command(BridgeCommand::PreviewTransition {
                            issue_id,
                            base_revision,
                            from_status,
                            to_status: target.clone(),
                        });
                    }
                }
                _ => {}
            }
            cx.notify();
            return;
        }

        if !mods.platform
            && !mods.control
            && !self.state.show_command_palette
            && !self.state.show_help_overlay
            && !self.state.show_quit_sheet
            && self.state.approval_review.open_approval_id.is_none()
        {
            if self.state.log_search_focused && self.state.inspector_issue_id.is_some() {
                if key == "backspace" {
                    self.state.log_search_query.pop();
                    cx.notify();
                    return;
                }
                if let Some(ch) = event.keystroke.key_char.as_deref() {
                    self.state.log_search_query.push_str(ch);
                    cx.notify();
                    return;
                }
            }
            let standalone_chat_visible = self.state.destination == Destination::Chat
                && (self.state.layout() == PaneLayout::ThreePane
                    || self.state.inspector_issue_id.is_none());
            let project_chat_visible = matches!(
                self.state.destination,
                Destination::Project(pid) if self.state.project_chat_composer_visible(pid)
            );
            let quarantined = self.state.ps.fence.quarantine_active
                || self.state.ps.fence.sends_suspended
                || self
                    .state
                    .active_chat_target()
                    .is_some_and(|(_, tid)| self.state.ps.fence.is_thread_quarantined(tid));
            let chat_visible = (standalone_chat_visible || project_chat_visible) && !quarantined;
            let strict_compose =
                standalone_chat_visible || (project_chat_visible && self.state.compose_focused);
            if project_chat_visible
                && self.state.compose_focused
                && (key == "escape" || key == "tab")
            {
                self.state.compose_focused = false;
                cx.notify();
                return;
            }
            match key {
                "e" if project_chat_visible && !self.state.compose_focused && !event.is_held => {
                    self.state.compose_focused = true;
                    cx.notify();
                }
                "v" if !strict_compose => {
                    self.state.toggle_issue_view_mode();
                    cx.notify();
                }
                "f" if !strict_compose => {
                    for buf in self.state.run_logs.values_mut() {
                        buf.resume_tail();
                    }
                    cx.notify();
                }
                "c" if !strict_compose && !event.is_held => {
                    self.state.show_create_issue = true;
                    self.state.create_issue_title.clear();
                    self.state.create_issue_project_id = if let Destination::Project(pid) =
                        self.state.destination
                    {
                        Some(pid)
                    } else {
                        let active_ws = self.state.active_workspace_id;
                        let matching: Vec<_> = self
                            .state
                            .projects
                            .iter()
                            .filter(|p| active_ws.is_none() || Some(p.workspace_id) == active_ws)
                            .collect();
                        if matching.len() == 1 {
                            Some(matching[0].project_id)
                        } else {
                            None
                        }
                    };
                    cx.notify();
                }
                "m" if !strict_compose && !event.is_held => {
                    let inspector_visible =
                        self.state.inspector_open || self.state.layout() != PaneLayout::ThreePane;
                    let visible_issue_id = self
                        .state
                        .inspector_issue_id
                        .filter(|_| inspector_visible)
                        .or(match self.state.destination {
                            Destination::Inbox => {
                                let now_utc = now_rfc3339_utc();
                                let ids: Vec<IssueId> = self
                                    .state
                                    .inbox_items
                                    .values()
                                    .filter(|i| match self.state.inbox_tab {
                                        InboxTab::Inbox => {
                                            !i.archived && !is_snooze_active(i, &now_utc)
                                        }
                                        InboxTab::Snoozed => {
                                            !i.archived && is_snooze_active(i, &now_utc)
                                        }
                                        InboxTab::Archived => i.archived,
                                    })
                                    .map(|i| i.issue_id)
                                    .collect();
                                self.state
                                    .inbox_selected_issue
                                    .filter(|id| ids.contains(id))
                            }
                            Destination::Project(pid) => {
                                self.state.selected_issue_id.filter(|id| {
                                    self.state.issues.get(id).is_some_and(|iss| {
                                        iss.project_id == pid
                                            && self
                                                .state
                                                .project_filter_priority
                                                .is_none_or(|pr| iss.priority == pr)
                                    })
                                })
                            }
                            Destination::Views => self.state.selected_issue_id.filter(|id| {
                                self.state.issues.get(id).is_some_and(|iss| {
                                    match self.state.builtin_view {
                                        BuiltinView::Working => {
                                            self.state.is_issue_in_progress(iss)
                                        }
                                        BuiltinView::MyIssues => iss
                                            .properties
                                            .get("assignee")
                                            .is_some_and(|a| a == &self.state.account_id),
                                        BuiltinView::AllIssues => true,
                                    }
                                })
                            }),
                            _ => None,
                        });
                    if let Some(issue_id) = visible_issue_id
                        && let Some(issue) = self.state.issues.get(&issue_id)
                    {
                        let allowed = self.state.allowed_transitions(issue_id);
                        if !self.state.synced {
                            self.state.status_banner = Some(
                                "Reconnect sync in progress — wait before moving issues."
                                    .to_owned(),
                            );
                        } else if allowed.is_empty() {
                            self.state.status_banner =
                                Some("No allowed transitions for this issue.".to_owned());
                        } else {
                            self.state.move_picker =
                                Some((issue_id, issue.revision, issue.status.clone()));
                            self.state.move_picker_focus = 0;
                        }
                        cx.notify();
                    }
                }
                "enter" if self.state.destination == Destination::Inbox && !chat_visible => {
                    if let Some(issue_id) = self.state.inbox_selected_issue {
                        let now_utc = now_rfc3339_utc();
                        let ids: Vec<IssueId> = self
                            .state
                            .inbox_items
                            .values()
                            .filter(|i| match self.state.inbox_tab {
                                InboxTab::Inbox => !i.archived && !is_snooze_active(i, &now_utc),
                                InboxTab::Snoozed => !i.archived && is_snooze_active(i, &now_utc),
                                InboxTab::Archived => i.archived,
                            })
                            .map(|i| i.issue_id)
                            .collect();
                        let page_size = 12usize;
                        let max_offset = (ids.len().saturating_sub(1) / page_size) * page_size;
                        let offset = self.state.inbox_offset().min(max_offset);
                        let end = (offset + page_size).min(ids.len());
                        if ids[offset..end].contains(&issue_id) {
                            self.state.inbox_return_anchor = Some(issue_id);
                            self.open_issue_and_subscribe(issue_id, false);
                            cx.notify();
                        }
                    }
                }
                "down" | "j" if self.state.destination == Destination::Inbox && !chat_visible => {
                    let now_utc = now_rfc3339_utc();
                    let ids: Vec<IssueId> = self
                        .state
                        .inbox_items
                        .values()
                        .filter(|i| match self.state.inbox_tab {
                            InboxTab::Inbox => !i.archived && !is_snooze_active(i, &now_utc),
                            InboxTab::Snoozed => !i.archived && is_snooze_active(i, &now_utc),
                            InboxTab::Archived => i.archived,
                        })
                        .map(|i| i.issue_id)
                        .collect();
                    if !ids.is_empty() {
                        let page_size = 12usize;
                        let max_offset = (ids.len().saturating_sub(1) / page_size) * page_size;
                        let offset = self.state.inbox_offset().min(max_offset);
                        let end = (offset + page_size).min(ids.len());
                        let next_idx = self
                            .state
                            .inbox_selected_issue
                            .and_then(|cur| ids.iter().position(|id| *id == cur))
                            .filter(|&i| i >= offset && i < end)
                            .map_or(offset, |i| (i + 1).min(ids.len() - 1));
                        self.state.inbox_selected_issue = Some(ids[next_idx]);
                        if next_idx >= offset + page_size {
                            self.state
                                .set_inbox_offset((next_idx / page_size) * page_size);
                        }
                        cx.notify();
                    }
                }
                "up" | "k" if self.state.destination == Destination::Inbox && !chat_visible => {
                    let now_utc = now_rfc3339_utc();
                    let ids: Vec<IssueId> = self
                        .state
                        .inbox_items
                        .values()
                        .filter(|i| match self.state.inbox_tab {
                            InboxTab::Inbox => !i.archived && !is_snooze_active(i, &now_utc),
                            InboxTab::Snoozed => !i.archived && is_snooze_active(i, &now_utc),
                            InboxTab::Archived => i.archived,
                        })
                        .map(|i| i.issue_id)
                        .collect();
                    if !ids.is_empty() {
                        let page_size = 12usize;
                        let max_offset = (ids.len().saturating_sub(1) / page_size) * page_size;
                        let offset = self.state.inbox_offset().min(max_offset);
                        let end = (offset + page_size).min(ids.len());
                        let next_idx = self
                            .state
                            .inbox_selected_issue
                            .and_then(|cur| ids.iter().position(|id| *id == cur))
                            .filter(|&i| i >= offset && i < end)
                            .map_or(end.saturating_sub(1), |i| i.saturating_sub(1));
                        self.state.inbox_selected_issue = Some(ids[next_idx]);
                        if next_idx < offset {
                            self.state
                                .set_inbox_offset((next_idx / page_size) * page_size);
                        }
                        cx.notify();
                    }
                }
                _ if chat_visible => {
                    if let Some((draft_key, _)) = self.state.active_chat_target() {
                        if key == "backspace" {
                            let mut buf = self.state.draft_for(&draft_key).to_owned();
                            buf.pop();
                            self.state.set_draft(draft_key, buf);
                            if project_chat_visible {
                                self.scroll_draft_to_tail.set(true);
                            }
                            cx.notify();
                        } else if key == "enter" {
                            let mut buf = self.state.draft_for(&draft_key).to_owned();
                            buf.push('\n');
                            self.state.set_draft(draft_key, buf);
                            if project_chat_visible {
                                self.scroll_draft_to_tail.set(true);
                            }
                            cx.notify();
                        } else if let Some(ch) = event.keystroke.key_char.as_deref() {
                            let mut buf = self.state.draft_for(&draft_key).to_owned();
                            buf.push_str(ch);
                            self.state.set_draft(draft_key, buf);
                            if project_chat_visible {
                                self.scroll_draft_to_tail.set(true);
                            }
                            cx.notify();
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn palette(&self) -> ThemePalette {
        ThemePalette::for_mode(self.state.theme)
    }

    fn breadcrumb(&self) -> String {
        let ws = self
            .state
            .active_workspace_id
            .and_then(|wid| self.state.workspaces.iter().find(|w| w.workspace_id == wid))
            .or_else(|| self.state.workspaces.first())
            .map_or("default", |w| w.display_name.as_str());
        let dest = match self.state.destination {
            Destination::Inbox => "Inbox".to_owned(),
            Destination::Approvals => "Approvals".to_owned(),
            Destination::Chat => "Chat".to_owned(),
            Destination::DocsVaults => "Docs / Vaults".to_owned(),
            Destination::Views => "Views".to_owned(),
            Destination::Project(pid) => self
                .state
                .projects
                .iter()
                .find(|p| p.project_id == pid)
                .map_or_else(
                    || "Project".to_owned(),
                    |p| format!("Projects / {}", p.name),
                ),
            Destination::AgentsSquads => "Agents & Squads".to_owned(),
            Destination::Autopilot => "Autopilot".to_owned(),
            Destination::Settings => "Settings".to_owned(),
            Destination::BotView => self
                .state
                .ps
                .open_bot_entry()
                .map_or_else(|| "Bot".to_owned(), |b| b.display_name.clone()),
            Destination::NodePanel => "Node Panel".to_owned(),
        };
        format!("{ws}  /  {dest}")
    }

    fn render_toolbar(
        &self,
        p: ThemePalette,
        layout: PaneLayout,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (pill_surface, pill_text) = match &self.state.node {
            NodeLifecycleState::Connected { .. } => (p.success_bg, p.success),
            NodeLifecycleState::VersionMismatch { .. } => (p.warning_bg, p.warning),
            NodeLifecycleState::Disconnected { .. }
            | NodeLifecycleState::RecoveryRequired { .. } => (p.danger_bg, p.danger),
            NodeLifecycleState::Probing | NodeLifecycleState::Spawning { .. } => {
                (p.info_bg, p.info)
            }
        };
        let scale = self.state.text_scale;
        let peer_suffix = if self.state.peer_count > 0 {
            format!(" · {} peers", self.state.peer_count)
        } else {
            String::new()
        };

        div()
            .id("toolbar")
            .h(px(TOOLBAR_HEIGHT_PT))
            .w_full()
            .flex()
            .items_center()
            .justify_between()
            .bg(color(p.panel))
            .border_b_1()
            .border_color(color(p.border))
            .pl(px(76.0))
            .pr(px(SPACE_12))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(SPACE_8))
                    .child(
                        toolbar_button("toggle-sidebar", "Sidebar", p, scale).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.state.sidebar_collapsed = !this.state.sidebar_collapsed;
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.text))
                            .child(self.breadcrumb()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(SPACE_8))
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                            .text_color(color(p.secondary))
                            .child(layout.label()),
                    )
                    .child(
                        toolbar_button("cmd-k", "⌘K", p, scale).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.state.show_command_palette = !this.state.show_command_palette;
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        toolbar_button("toggle-theme", self.state.theme.label(), p, scale)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.theme = this.state.theme.toggle();
                                cx.notify();
                            })),
                    )
                    .child(
                        toolbar_button("toggle-inspector", "⌥⌘B", p, scale).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.state.inspector_open = !this.state.inspector_open;
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        div()
                            .px(px(SPACE_8))
                            .py(px(SPACE_4))
                            .rounded(px(CONTROL_RADIUS_PT))
                            .bg(color(pill_surface))
                            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                            .text_color(color(pill_text))
                            .child(format!("{}{}", self.state.node.pill_label(), peer_suffix)),
                    ),
            )
    }

    fn render_sidebar(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let scale = self.state.text_scale;
        let unread = self.state.unread_inbox_count();
        let pending_approvals = self.state.pending_approvals_count();

        let mut nav = div()
            .id("sidebar")
            .w(px(SIDEBAR_WIDTH_PT))
            .h_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .bg(color(p.panel))
            .border_r_1()
            .border_color(color(p.border))
            .p(px(SPACE_8))
            .gap(px(SPACE_4));

        nav = nav.child(section_label("WORKSPACE", p, scale));

        if !self.state.ps.catalog.hosts.is_empty() || !self.state.ps.profiles.is_empty() {
            let ws_label = self
                .state
                .active_workspace_id
                .and_then(|wid| {
                    self.state
                        .workspaces
                        .iter()
                        .find(|w| w.workspace_id == wid)
                        .map(|w| w.slug.as_str())
                })
                .unwrap_or("default");
            let ps_rows = self.state.ps.build_sidebar_rows(ws_label);
            for (idx, row) in ps_rows.into_iter().enumerate() {
                use crate::profiles_spaces::{ProfilesSpacesState, SidebarRow};
                let label = match &row {
                    SidebarRow::SpaceHeading {
                        profile_name,
                        space_name,
                        cue,
                        ..
                    } => format!("[{cue}] {space_name} · {profile_name}"),
                    SidebarRow::Favorite {
                        entry,
                        availability,
                    } => {
                        let off = if *availability == synapse::somad::CatalogAvailability::Offline {
                            " [OFFLINE]"
                        } else {
                            ""
                        };
                        format!(
                            "★ {} ({}){}",
                            entry.bot_display_name,
                            entry.daemon_name.as_str(),
                            off
                        )
                    }
                    SidebarRow::NodeHeader {
                        host,
                        active_workspace_label,
                    } => format!(
                        "{} · ws:{active_workspace_label}",
                        host.daemon_name.as_str()
                    ),
                    SidebarRow::TeamFolder {
                        name, collapsed, ..
                    } => {
                        let arrow = if *collapsed { "▸" } else { "▾" };
                        format!("{arrow} {name}")
                    }
                    SidebarRow::Bot {
                        entry,
                        in_folder,
                        is_lead,
                        peer_offline,
                        ..
                    } => {
                        let indent = if in_folder.is_some() { "  " } else { "" };
                        let badge = ProfilesSpacesState::format_workload_badge(
                            entry.waiting_count,
                            entry.in_progress_count,
                            *is_lead,
                        );
                        let off = if *peer_offline { " [OFFLINE]" } else { "" };
                        format!("{indent}{} {badge}{off}", entry.display_name)
                    }
                };
                let row_el = div()
                    .id(("ps-row", idx))
                    .px(px(SPACE_8))
                    .py(px(SPACE_4))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.text))
                    .cursor_pointer()
                    .hover(|s| s.bg(color(p.hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        match &row {
                            SidebarRow::TeamFolder {
                                host_id, squad_id, ..
                            } => {
                                // Strictly folds/expands folder without navigating away.
                                this.state.ps.toggle_folder(*host_id, *squad_id);
                            }
                            SidebarRow::Bot { entry, .. } => {
                                this.state.ps.open_bot_fresh(entry.host_id, entry.bot_id);
                                this.state.destination = Destination::BotView;
                            }
                            SidebarRow::Favorite { entry, .. } => {
                                this.state
                                    .ps
                                    .open_bot_fresh(entry.target_host_id, entry.bot_id);
                                this.state.destination = Destination::BotView;
                            }
                            SidebarRow::NodeHeader { host, .. } => {
                                this.state.ps.open_node_panel_host = Some(host.host_id);
                                this.state.destination = Destination::NodePanel;
                            }
                            SidebarRow::SpaceHeading { .. } => {}
                        }
                        cx.notify();
                    }))
                    .child(label);
                nav = nav.child(row_el);
            }
            if self.state.ps.fence.quarantine_active {
                nav = nav.child(
                    div()
                        .px(px(SPACE_8))
                        .py(px(SPACE_4))
                        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                        .text_color(color(p.warning))
                        .child("Verifying access…"),
                );
            }
            let grouped = self.state.ps.spaces_grouped_by_profile();
            if !grouped.is_empty() {
                let mut rail = div()
                    .mt_auto()
                    .pt(px(SPACE_8))
                    .border_t_1()
                    .border_color(color(p.border))
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(SPACE_4));
                for (g_idx, (_pid, spaces)) in grouped.into_iter().enumerate() {
                    if g_idx > 0 {
                        rail = rail.child(
                            div()
                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                .text_color(color(p.secondary))
                                .child("|"),
                        );
                    }
                    for s in spaces {
                        let pid = s.profile_id;
                        let sid = s.space_id;
                        let active = self.state.ps.active_space_id == Some(sid);
                        let label = if active {
                            format!("[{}]", s.cue)
                        } else {
                            s.cue.clone()
                        };
                        rail = rail.child(
                            div()
                                .id(("space-btn", sid.as_u128() as usize))
                                .px(px(SPACE_4))
                                .rounded(px(CONTROL_RADIUS_PT))
                                .cursor_pointer()
                                .bg(if active {
                                    color(p.selection)
                                } else {
                                    color(p.panel)
                                })
                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                .text_color(color(p.text))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let profile_changed =
                                        this.state.ps.active_profile_id != Some(pid);
                                    if profile_changed {
                                        this.state.ps.switch_profile(pid);
                                    }
                                    this.state.ps.switch_space(sid);
                                    if profile_changed {
                                        let _ =
                                            this.send_command(BridgeCommand::ResubscribeCatalog {
                                                profile_id: Some(pid),
                                                fence_epoch: this.state.ps.fence.client_fence_epoch,
                                            });
                                    }
                                    cx.notify();
                                }))
                                .child(label),
                        );
                    }
                }
                nav = nav.child(rail);
            }
            return nav;
        }

        let rows: Vec<(&str, &str, Option<usize>, Destination)> = vec![
            (
                "nav-inbox",
                "Inbox",
                Some(unread).filter(|&n| n > 0),
                Destination::Inbox,
            ),
            (
                "nav-approvals",
                "Approvals",
                Some(pending_approvals).filter(|&n| n > 0),
                Destination::Approvals,
            ),
            ("nav-chat", "Chat", None, Destination::Chat),
            ("nav-docs", "Docs / Vaults", None, Destination::DocsVaults),
            ("nav-views", "Views", None, Destination::Views),
        ];

        for (id, label, badge, dest) in rows {
            let active = self.state.destination == dest;
            nav = nav.child(
                sidebar_row(id, label, badge, active, p, scale).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.close_detail_and_unsubscribe();
                        this.state.approval_review.dismiss();
                        this.state.destination = dest;
                        cx.notify();
                    },
                )),
            );
        }

        nav = nav
            .child(div().h(px(SPACE_8)))
            .child(section_label("PROJECTS", p, scale));

        if self.state.projects.is_empty() {
            nav = nav.child(
                div()
                    .px(px(SPACE_8))
                    .py(px(SPACE_4))
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.secondary))
                    .child("Pin a project"),
            );
        } else {
            for proj in &self.state.projects {
                let pid = proj.project_id;
                let ws_id = proj.workspace_id;
                let active = self.state.destination == Destination::Project(pid);
                let id = format!("nav-proj-{}", proj.key_prefix);
                let label = format!("# {}", proj.name);
                nav = nav.child(sidebar_row(&id, &label, None, active, p, scale).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.close_detail_and_unsubscribe();
                        this.state.approval_review.dismiss();
                        if this.state.active_workspace_id != Some(ws_id) {
                            this.state.selected_doc_id = None;
                        }
                        this.state.active_workspace_id = Some(ws_id);
                        this.state.destination = Destination::Project(pid);
                        this.state.focused_board_list = false;
                        cx.notify();
                    }),
                ));
            }
        }

        nav = nav
            .child(div().h(px(SPACE_8)))
            .child(section_label("SYSTEM", p, scale));

        for (id, label, dest) in [
            ("nav-agents", "Agents & Squads", Destination::AgentsSquads),
            ("nav-autopilot", "Autopilot", Destination::Autopilot),
            ("nav-settings", "Settings", Destination::Settings),
        ] {
            let active = self.state.destination == dest;
            nav = nav.child(
                sidebar_row(id, label, None, active, p, scale).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.close_detail_and_unsubscribe();
                        this.state.approval_review.dismiss();
                        this.state.destination = dest;
                        cx.notify();
                    },
                )),
            );
        }

        nav
    }

    fn render_main(
        &self,
        p: ThemePalette,
        layout: PaneLayout,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let scale = self.state.text_scale;
        let is_bot_view = self.state.destination == Destination::BotView;
        let mut container = div()
            .id("main-pane")
            .flex_1()
            .h_full()
            .min_w_0()
            .flex()
            .flex_col()
            .bg(color(p.canvas))
            .when(!is_bot_view, |el| el.p(px(SPACE_16)).gap(px(SPACE_12)));

        if let Some(banner) = self.render_node_banner(p, scale, cx) {
            container = container.child(banner);
        }

        if let Some(msg) = &self.state.status_banner {
            container = container.child(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.info_bg))
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.info))
                    .child(msg.clone()),
            );
        }

        if self.state.show_create_issue {
            let active_ws = self.state.active_workspace_id;
            let ws_projects: Vec<_> = self
                .state
                .projects
                .iter()
                .filter(|pr| active_ws.is_none() || Some(pr.workspace_id) == active_ws)
                .map(|pr| (pr.project_id, format!("# {} ({})", pr.name, pr.key_prefix)))
                .collect();
            let bound_label = self
                .state
                .create_issue_project_id
                .and_then(|pid| self.state.projects.iter().find(|pr| pr.project_id == pid))
                .map_or_else(
                    || "(select project)".to_owned(),
                    |pr| format!("# {} ({})", pr.name, pr.key_prefix),
                );
            let title_text = if self.state.create_issue_title.is_empty() {
                "Type issue title…".to_owned()
            } else {
                self.state.create_issue_title.clone()
            };
            let mut banner = div()
                .p(px(SPACE_12))
                .rounded(px(CONTROL_RADIUS_PT))
                .bg(color(p.panel))
                .border_1()
                .border_color(color(p.focus_ring))
                .flex()
                .flex_col()
                .gap(px(SPACE_8))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(format!("New issue in {bound_label}: {title_text}")),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(px(SPACE_8))
                                .child(
                                    toolbar_button("create-cancel", "Cancel (Esc)", p, scale)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.show_create_issue = false;
                                            this.state.create_issue_title.clear();
                                            this.state.create_issue_project_id = None;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    toolbar_button("create-submit", "Create (Return)", p, scale)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.submit_create_issue();
                                            cx.notify();
                                        })),
                                ),
                        ),
                );
            let missing_or_cross_workspace =
                self.state.create_issue_project_id.is_some_and(|pid| {
                    !self.state.projects.iter().any(|pr| {
                        pr.project_id == pid && active_ws.is_none_or(|ws| pr.workspace_id == ws)
                    })
                });
            if ws_projects.len() > 1
                || self.state.create_issue_project_id.is_none()
                || missing_or_cross_workspace
            {
                let mut chips = div().flex().gap(px(SPACE_4)).items_center();
                for (pid, label) in ws_projects {
                    let selected = self.state.create_issue_project_id == Some(pid);
                    chips = chips.child(
                        tab_chip(format!("create-proj-{pid}"), &label, selected, p, scale)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.state.create_issue_project_id = Some(pid);
                                cx.notify();
                            })),
                    );
                }
                banner = banner.child(chips);
            }
            container = container.child(banner);
        }

        if let Some((issue_id, base_revision, from_status)) = self.state.move_picker.clone() {
            let allowed = self.state.allowed_transitions(issue_id);
            let focus = self.state.move_picker_focus;
            let title = self
                .state
                .issues
                .get(&issue_id)
                .map_or_else(|| "issue".to_owned(), |i| i.key.as_str().to_owned());
            let mut choices = div().flex().flex_wrap().gap(px(SPACE_8)).child(
                div()
                    .rounded(px(CONTROL_RADIUS_PT))
                    .border_1()
                    .border_color(color(if focus == 0 { p.focus_ring } else { p.panel }))
                    .child(
                        toolbar_button("move-picker-cancel", "Cancel (Esc)", p, scale).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.state.move_picker = None;
                                this.state.move_picker_focus = 0;
                                cx.notify();
                            }),
                        ),
                    ),
            );
            for (idx, (target, _label, _starts_run)) in allowed.into_iter().enumerate() {
                let t_key = target.clone();
                let from_key = from_status.clone();
                let is_focused = focus == idx + 1;
                choices = choices.child(
                    div()
                        .rounded(px(CONTROL_RADIUS_PT))
                        .border_1()
                        .border_color(color(if is_focused { p.focus_ring } else { p.panel }))
                        .child(
                            toolbar_button(
                                SharedString::from(format!("mp-{target}")),
                                format!("→ {target}"),
                                p,
                                scale,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.state.move_picker = None;
                                    this.state.move_picker_focus = 0;
                                    let _ = this.send_command(BridgeCommand::PreviewTransition {
                                        issue_id,
                                        base_revision,
                                        from_status: from_key.clone(),
                                        to_status: t_key.clone(),
                                    });
                                    cx.notify();
                                },
                            )),
                        ),
                );
            }
            container = container.child(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.panel))
                    .border_1()
                    .border_color(color(p.focus_ring))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.text))
                            .child(format!(
                                "Move {title} (from `{from_status}` r{base_revision}):"
                            )),
                    )
                    .child(choices),
            );
        }

        if let Some(pending) = self.state.pending_move_warning.clone() {
            let issue_id = pending.issue_id;
            let rev = pending.base_revision;
            let to_status = pending.to_status;
            let warning = pending.message;
            container = container.child(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.warning_bg))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.warning))
                            .child(warning),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(SPACE_8))
                            .child(
                                toolbar_button("cancel-move", "Cancel (Esc)", p, scale).on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.state.pending_move_warning = None;
                                        cx.notify();
                                    }),
                                ),
                            )
                            .child(
                                toolbar_button("confirm-move", "Move & start run", p, scale)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let current_epoch =
                                            this.bridge.as_ref().map_or(0, SomaBridge::epoch);
                                        let matches_epoch = this
                                            .state
                                            .pending_move_warning
                                            .as_ref()
                                            .is_some_and(|w| w.epoch == current_epoch);
                                        if matches_epoch {
                                            this.state.status_banner = None;
                                            let _ =
                                                this.send_command(BridgeCommand::TransitionIssue {
                                                    command_id: soma_client::new_command_id(),
                                                    issue_id,
                                                    base_revision: rev,
                                                    to_status: to_status.clone(),
                                                });
                                        } else {
                                            this.state.status_banner = Some(
                                                "Connection resynced — please choose a move again."
                                                    .to_owned(),
                                            );
                                        }
                                        this.state.pending_move_warning = None;
                                        cx.notify();
                                    })),
                            ),
                    ),
            );
        }

        // At 2-pane (653–1013 pt) and 1-pane (<653 pt), open Issue Detail in place in Main.
        if layout != PaneLayout::ThreePane && self.state.inspector_issue_id.is_some() {
            return container.child(self.render_issue_detail_content(p, scale, cx));
        }

        let body = match self.state.destination {
            Destination::Inbox => self.render_inbox(p, scale, cx).into_any_element(),
            Destination::Approvals => self.render_approvals(p, scale, cx).into_any_element(),
            Destination::Chat => self.render_chat(p, scale, cx).into_any_element(),
            Destination::DocsVaults => self.render_docs(p, scale, cx).into_any_element(),
            Destination::Views => self.render_views(p, scale, cx).into_any_element(),
            Destination::Project(pid) => self.render_project(pid, p, scale, cx).into_any_element(),
            Destination::AgentsSquads => self.render_roster(p, scale, cx).into_any_element(),
            Destination::Autopilot => self.render_autopilot(p, scale, cx).into_any_element(),
            Destination::Settings => self.render_settings(p, scale, cx).into_any_element(),
            Destination::BotView => self.render_bot_view(p, scale).into_any_element(),
            Destination::NodePanel => self.render_node_panel(p, scale).into_any_element(),
        };

        container.child(body)
    }

    fn render_bot_view(&self, p: ThemePalette, scale: f32) -> impl IntoElement {
        use crate::profiles_spaces::{BotPaneWidths, BotViewMode, ProfilesSpacesState};
        if self.state.ps.fence.quarantine_active {
            return div()
                .p(px(SPACE_16))
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(p.warning))
                .child("Verifying access — unverified bot data hidden.");
        }
        let Some(bot) = self.state.ps.open_bot_entry() else {
            return div()
                .p(px(SPACE_16))
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(p.secondary))
                .child("Select a bot from the sidebar.");
        };
        let mode = BotViewMode::from_flags(bot.bot_role, bot.direct_chat_allowed);
        let widths = BotPaneWidths::compute(self.state.window_width_pt, mode);
        let title = match mode {
            BotViewMode::WorkerDirectChat => format!("Main chat · {} [worker]", bot.display_name),
            BotViewMode::WorkerNoChat => format!("Tasks · {} [worker · no-chat]", bot.display_name),
            BotViewMode::LeadDirectChat => format!("Main chat · {} [lead]", bot.display_name),
            BotViewMode::LeadNoChat => {
                format!("Project Sets · {} [lead · no-chat]", bot.display_name)
            }
        };
        let mut left = div()
            .flex_1()
            .flex()
            .flex_col()
            .gap(px(SPACE_8))
            .p(px(SPACE_16))
            .child(
                div()
                    .text_size(px(scaled_pt(TYPE_HEADING_PT, scale)))
                    .text_color(color(p.text))
                    .child(title),
            );
        if mode.is_lead() {
            left = left.child(
                div()
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.secondary))
                    .child("Squad intake & Project Sets (zero personal worker slots)"),
            );
            for receipt in &self.state.ps.routing_receipts {
                left = left.child(
                    div()
                        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                        .text_color(color(p.accent))
                        .child(ProfilesSpacesState::format_routing_receipt_chip(
                            receipt,
                            self.state.ps.fence.receipts_hidden,
                        )),
                );
            }
        } else {
            left = left.child(
                div()
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.secondary))
                    .child(format!(
                        "Waiting ({}/{}) · In progress ({}/{})",
                        bot.waiting_count,
                        bot.max_waiting
                            .map_or_else(|| "∞".to_owned(), |v| v.to_string()),
                        bot.in_progress_count,
                        bot.max_in_progress
                            .map_or_else(|| "∞".to_owned(), |v| v.to_string()),
                    )),
            );
        }
        if let Some(snap) = &self.state.ps.bot_inspector.snapshot {
            left = left.child(
                div()
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.secondary))
                    .child(format!(
                        "Cost: {}",
                        ProfilesSpacesState::format_cost_usage(&snap.cost_usage)
                    )),
            );
        }
        let mut container = div().flex().flex_row().size_full().child(left);
        if widths.right_pt > 0.0 {
            let right_label = if widths.lead_kanban_split {
                "Project Sets & Kanban (50/50 split)"
            } else if widths.master_detail_reversed {
                "Selected task / project detail (no direct chat)"
            } else {
                "Auxiliary Panel"
            };
            container = container.child(
                div()
                    .w(px(widths.right_pt))
                    .h_full()
                    .flex_shrink_0()
                    .border_l_1()
                    .border_color(color(p.border))
                    .p(px(SPACE_16))
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.secondary))
                    .child(right_label),
            );
        }
        container
    }

    fn render_node_panel(&self, p: ThemePalette, scale: f32) -> impl IntoElement {
        if self.state.ps.fence.quarantine_active {
            return div()
                .p(px(SPACE_16))
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(p.warning))
                .child("Verifying access — unverified node data hidden.");
        }
        let target_host = self.state.ps.open_node_panel_host;
        let host_label = target_host
            .and_then(|hid| self.state.ps.catalog.hosts.get(&hid))
            .map_or("Node Panel", |h| h.daemon_name.as_str());
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(SPACE_8))
            .p(px(SPACE_16))
            .child(
                div()
                    .text_size(px(scaled_pt(TYPE_HEADING_PT, scale)))
                    .text_color(color(p.text))
                    .child(format!(
                        "{host_label} — Bots, Tasks, Projects, Autopilot & Vaults"
                    )),
            );
        for bot in self
            .state
            .ps
            .catalog
            .bots
            .values()
            .filter(|b| target_host.is_none_or(|hid| b.host_id == hid))
        {
            body = body.child(
                div()
                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                    .text_color(color(p.text))
                    .child(format!(
                        "{} · W:{} R:{}",
                        bot.display_name, bot.waiting_count, bot.in_progress_count
                    )),
            );
        }
        body
    }

    fn render_node_banner(
        &self,
        p: ThemePalette,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        match &self.state.node {
            NodeLifecycleState::VersionMismatch {
                client_major,
                node_major,
                node_version,
                ..
            } => Some(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.warning_bg))
                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                    .text_color(color(p.warning))
                    .child(format!(
                        "Protocol version mismatch: client v{client_major} vs node v{node_major} ({node_version}). Read-only mode active; external node left untouched."
                    )),
            ),
            NodeLifecycleState::Disconnected {
                last_synced_label,
                reason,
                ..
            } => Some(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.info_bg))
                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                    .text_color(color(p.info))
                    .child(format!(
                        "Local Soma Node disconnected ({reason}). Read-only cached view · last synced: {last_synced_label}."
                    )),
            ),
            NodeLifecycleState::RecoveryRequired { title, detail, .. } => Some(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.danger_bg))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.danger))
                            .child(format!("{title}: {detail} (no duplicate node spawned)")),
                    )
                    .child(
                        toolbar_button("retry-attach", "Retry connection", p, scale).on_click(
                            cx.listener(|this, _, _, cx| {
                                let _ = this.send_command(BridgeCommand::Resync);
                                cx.notify();
                            }),
                        ),
                    ),
            ),
            _ => None,
        }
    }

    fn render_inbox(
        &self,
        p: ThemePalette,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading("Inbox", p, scale))
                .child(
                    div()
                        .flex()
                        .gap(px(SPACE_4))
                        .child(
                            tab_chip(
                                "tab-inbox",
                                "Inbox",
                                self.state.inbox_tab == InboxTab::Inbox,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.inbox_tab = InboxTab::Inbox;
                                this.state.inbox_selected_issue = None;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "tab-snoozed",
                                "Snoozed",
                                self.state.inbox_tab == InboxTab::Snoozed,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.inbox_tab = InboxTab::Snoozed;
                                this.state.inbox_selected_issue = None;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "tab-archived",
                                "Archived",
                                self.state.inbox_tab == InboxTab::Archived,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.inbox_tab = InboxTab::Archived;
                                this.state.inbox_selected_issue = None;
                                cx.notify();
                            })),
                        ),
                ),
        );

        let now_utc = now_rfc3339_utc();
        let items: Vec<_> = self
            .state
            .inbox_items
            .values()
            .filter(|i| match self.state.inbox_tab {
                InboxTab::Inbox => !i.archived && !is_snooze_active(i, &now_utc),
                InboxTab::Snoozed => !i.archived && is_snooze_active(i, &now_utc),
                InboxTab::Archived => i.archived,
            })
            .collect();

        if items.is_empty() {
            root = root.child(empty_state(
                "All caught up",
                "Grouped issue updates appear here without auto-marking read on cursor focus.",
                p,
                scale,
            ));
        } else {
            let total = items.len();
            let page_size = 12usize;
            let max_offset = (total.saturating_sub(1) / page_size) * page_size;
            let offset = self.state.inbox_offset().min(max_offset);
            let end = (offset + page_size).min(total);
            if total > page_size {
                root = root.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                .text_color(color(p.secondary))
                                .child(format!(
                                    "Showing {}–{} of {total} (j/k or arrows, Return to open)",
                                    offset + 1,
                                    end
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(px(SPACE_4))
                                .child(toolbar_button("inbox-prev", "Up", p, scale).on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        let next =
                                            this.state.inbox_offset().saturating_sub(page_size);
                                        this.state.set_inbox_offset(next);
                                        let now_utc = now_rfc3339_utc();
                                        let first_on_page = this
                                            .state
                                            .inbox_items
                                            .values()
                                            .filter(|i| match this.state.inbox_tab {
                                                InboxTab::Inbox => {
                                                    !i.archived && !is_snooze_active(i, &now_utc)
                                                }
                                                InboxTab::Snoozed => {
                                                    !i.archived && is_snooze_active(i, &now_utc)
                                                }
                                                InboxTab::Archived => i.archived,
                                            })
                                            .nth(next)
                                            .map(|i| i.issue_id);
                                        this.state.inbox_selected_issue = first_on_page;
                                        cx.notify();
                                    }),
                                ))
                                .child(toolbar_button("inbox-next", "Down", p, scale).on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        let cur = this.state.inbox_offset();
                                        if cur + page_size < total {
                                            let next = cur + page_size;
                                            this.state.set_inbox_offset(next);
                                            let now_utc = now_rfc3339_utc();
                                            let first_on_page = this
                                                .state
                                                .inbox_items
                                                .values()
                                                .filter(|i| match this.state.inbox_tab {
                                                    InboxTab::Inbox => {
                                                        !i.archived
                                                            && !is_snooze_active(i, &now_utc)
                                                    }
                                                    InboxTab::Snoozed => {
                                                        !i.archived && is_snooze_active(i, &now_utc)
                                                    }
                                                    InboxTab::Archived => i.archived,
                                                })
                                                .nth(next)
                                                .map(|i| i.issue_id);
                                            this.state.inbox_selected_issue = first_on_page;
                                        }
                                        cx.notify();
                                    }),
                                )),
                        ),
                );
            }
            for item in &items[offset..end] {
                let issue_id = item.issue_id;
                let selected = self.state.inbox_selected_issue == Some(issue_id);
                let marker = if item.unread { "● " } else { "" };
                let is_unread = item.unread;
                let latest_seq = item.latest_sequence;
                let key_str = item.issue_key.as_str().to_owned();
                root = root.child(
                    div()
                        .id(SharedString::from(format!("inbox-{key_str}")))
                        .h(px(ROW_HEIGHT_PT * scale))
                        .px(px(SPACE_12))
                        .rounded(px(CONTROL_RADIUS_PT))
                        .bg(color(if selected { p.selection } else { p.panel }))
                        .border_1()
                        .border_color(color(if selected { p.focus_ring } else { p.border }))
                        .flex()
                        .items_center()
                        .justify_between()
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.state.inbox_selected_issue = Some(issue_id);
                            this.state.inbox_return_anchor = Some(issue_id);
                            this.open_issue_and_subscribe(issue_id, false);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(format!("{marker}{key_str}  {}", item.title)),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(px(SPACE_4))
                                .child(
                                    toolbar_button(
                                        SharedString::from(format!("inbox-read-{key_str}")),
                                        if is_unread {
                                            "Mark read"
                                        } else {
                                            "Mark unread"
                                        },
                                        p,
                                        scale,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            let mutation = if is_unread {
                                                InboxMutation::MarkRead {
                                                    issue_id,
                                                    through_sequence: latest_seq,
                                                }
                                            } else {
                                                InboxMutation::MarkUnread { issue_id }
                                            };
                                            let _ = this.send_command(
                                                BridgeCommand::ApplyInboxMutation {
                                                    command_id: soma_client::new_command_id(),
                                                    mutation,
                                                },
                                            );
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    toolbar_button(
                                        SharedString::from(format!("inbox-snooze-{key_str}")),
                                        "Snooze",
                                        p,
                                        scale,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            let now = std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map_or(0, |d| d.as_secs());
                                            let until_str = crate::state::now_rfc3339_utc_plus(
                                                now.saturating_add(3600),
                                            );
                                            if let Ok(until) =
                                                synapse::ids::Timestamp::parse(&until_str)
                                            {
                                                let _ = this.send_command(
                                                    BridgeCommand::ApplyInboxMutation {
                                                        command_id: soma_client::new_command_id(),
                                                        mutation: InboxMutation::Snooze {
                                                            issue_id,
                                                            until,
                                                        },
                                                    },
                                                );
                                            }
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    toolbar_button(
                                        SharedString::from(format!("inbox-archive-{key_str}")),
                                        "Archive",
                                        p,
                                        scale,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            let _ = this.send_command(
                                                BridgeCommand::ApplyInboxMutation {
                                                    command_id: soma_client::new_command_id(),
                                                    mutation: InboxMutation::Archive { issue_id },
                                                },
                                            );
                                            cx.notify();
                                        },
                                    )),
                                ),
                        ),
                );
            }
        }
        root
    }

    #[allow(clippy::too_many_lines)]
    fn render_approvals(
        &self,
        p: ThemePalette,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(heading("Approvals", p, scale));
        root = root.child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child("Human-only gate · arrivals never steal focus · two-step confirmation with Back focused first."),
        );

        if let Some(err) = &self.state.approval_review.last_error {
            root = root.child(
                div()
                    .p(px(SPACE_8))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.danger_bg))
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.danger))
                    .child(err.clone()),
            );
        }

        if self.state.approvals.is_empty() {
            return root.child(empty_state(
                "No pending approvals",
                "Human-only approval requests from Soma Node will queue here.",
                p,
                scale,
            ));
        }

        for approval in self.state.approvals.values() {
            let id = approval.approval_id;
            let locked = self.state.approval_review.is_locked(id);
            let expired = is_approval_expired(approval);
            let badge = if locked {
                "PENDING LOCK"
            } else if expired {
                "EXPIRED"
            } else {
                match approval.state {
                    ApprovalState::Pending => "Pending",
                    ApprovalState::Approved => "Approved",
                    ApprovalState::Denied => "Denied",
                    ApprovalState::Expired => "Expired",
                }
            };
            root = root.child(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(SHEET_RADIUS_PT))
                    .bg(color(p.panel))
                    .border_1()
                    .border_color(color(p.border))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_8))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                    .text_color(color(p.text))
                                    .child(approval.requested_action.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                    .text_color(color(if expired { p.danger } else { p.warning }))
                                    .child(badge),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                            .text_color(color(p.secondary))
                            .child(format!(
                                "Scope: {} · {}",
                                approval.scope, approval.consequences
                            )),
                    )
                    .child(
                        div().flex().gap(px(SPACE_8)).child(
                            toolbar_button(
                                SharedString::from(format!("review-{id}")),
                                "Review",
                                p,
                                scale,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.state.approval_review.open(id);
                                    cx.notify();
                                },
                            )),
                        ),
                    ),
            );
        }

        if let Some(open_id) = self.state.approval_review.open_approval_id
            && let Some(approval) = self.state.approvals.get(&open_id)
        {
            let locked = self.state.approval_review.is_locked(open_id);
            let expired = is_approval_expired(approval);
            let confirming = self.state.approval_review.confirming;
            let app_a = approval.clone();
            let app_d = approval.clone();
            let app_c = approval.clone();

            let mut buttons = div().flex().gap(px(SPACE_8));
            if let Some((choice, _rev)) = confirming {
                let label = match choice {
                    PendingDecisionChoice::Approve => "Confirm Approve",
                    PendingDecisionChoice::Deny => "Confirm Deny",
                };
                buttons = buttons
                    .child(
                        toolbar_button("approval-back", "Back", p, scale)
                            .border_color(color(
                                if self.state.approval_review.focus
                                    == crate::state::ApprovalFocus::ConfirmBack
                                {
                                    p.focus_ring
                                } else {
                                    p.border_strong
                                },
                            ))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.approval_review.confirming = None;
                                this.state.approval_review.focus =
                                    crate::state::ApprovalFocus::NeutralDefer;
                                cx.notify();
                            })),
                    )
                    .child(
                        toolbar_button("approval-confirm", label, p, scale)
                            .border_color(color(
                                if self.state.approval_review.focus
                                    == crate::state::ApprovalFocus::ConfirmSubmit
                                {
                                    p.focus_ring
                                } else {
                                    p.border_strong
                                },
                            ))
                            .on_click(cx.listener(move |this, click: &gpui::ClickEvent, _, cx| {
                                // Ignore carried-over double-clicks so a fresh activation is required.
                                if click.click_count() != 1 {
                                    return;
                                }
                                if !this.state.synced {
                                    this.state.approval_review.last_error = Some(
                                        "Reconnect sync in progress — wait before deciding."
                                            .to_owned(),
                                    );
                                    cx.notify();
                                    return;
                                }
                                if let Some((command_id, decision_choice)) =
                                    this.state.approval_review.submit(&app_c, true)
                                {
                                    let decision = match decision_choice {
                                        PendingDecisionChoice::Approve => ApprovalDecision::Approve,
                                        PendingDecisionChoice::Deny => ApprovalDecision::Deny,
                                    };
                                    if let Err(err) =
                                        this.send_command(BridgeCommand::DecideApproval {
                                            command_id,
                                            approval_id: app_c.approval_id,
                                            base_revision: app_c.revision,
                                            decision,
                                        })
                                    {
                                        this.state.approval_review.reconcile(app_c.approval_id);
                                        this.state.approval_review.last_error = Some(err);
                                    }
                                }
                                cx.notify();
                            })),
                    );
            } else {
                buttons = buttons.child(
                    toolbar_button("approval-defer", "Defer / Esc", p, scale).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.approval_review.dismiss();
                            cx.notify();
                        }),
                    ),
                );
                if !locked && !expired && approval.state == ApprovalState::Pending {
                    buttons = buttons
                        .child(
                            toolbar_button("approval-approve", "Approve…", p, scale).on_click(
                                cx.listener(move |this, _, _, cx| {
                                    this.state
                                        .approval_review
                                        .begin_confirm(&app_a, PendingDecisionChoice::Approve);
                                    cx.notify();
                                }),
                            ),
                        )
                        .child(toolbar_button("approval-deny", "Deny…", p, scale).on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.state
                                    .approval_review
                                    .begin_confirm(&app_d, PendingDecisionChoice::Deny);
                                cx.notify();
                            }),
                        ));
                }
            }

            root = root.child(
                div()
                    .p(px(SPACE_16))
                    .rounded(px(SHEET_RADIUS_PT))
                    .bg(color(p.elevated))
                    .border_1()
                    .border_color(color(p.border_strong))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_8))
                    .child(heading(
                        if confirming.is_some() {
                            "Confirm Approval Decision (Back focused)"
                        } else {
                            "Approval Review (Neutral Focus)"
                        },
                        p,
                        scale,
                    ))
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.text))
                            .child(format!(
                                "{} · rev {} · expires {}",
                                approval.requested_action,
                                approval.revision,
                                approval.expires_at.as_str()
                            )),
                    )
                    .child(buttons),
            );
        }

        root
    }

    fn render_chat(&self, p: ThemePalette, scale: f32, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(heading("Chat & Sessions", p, scale));

        let active = self
            .state
            .active_session_id
            .and_then(|sid| self.state.sessions.iter().find(|s| s.session_id == sid))
            .or_else(|| self.state.sessions.first());

        let audience = match active {
            Some(s) if s.peer_tainted => "Audience: Peer-tainted · Restricted cross-host scope",
            Some(_) => "Audience: Scope unknown (server metadata unavailable)",
            None => "Audience: No active session",
        };
        root = root.child(
            div()
                .px(px(SPACE_12))
                .py(px(SPACE_4))
                .rounded(px(CONTROL_RADIUS_PT))
                .bg(color(p.info_bg))
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.info))
                .child(audience),
        );

        if self.state.sessions.is_empty() {
            return root.child(empty_state(
                "No sessions yet",
                "Private 1:1 sessions and Project Lead Agent chats appear here. Return inserts newline; ⌘Return sends.",
                p,
                scale,
            ));
        }

        for s in &self.state.sessions {
            let sid = s.session_id;
            let s_thread = s.thread_id;
            let selected = active.is_some_and(|a| a.session_id == sid);
            let taint = if s.peer_tainted {
                " · Peer-tainted"
            } else {
                ""
            };
            root = root.child(
                div()
                    .id(SharedString::from(format!("sess-{sid}")))
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(if selected { p.selection } else { p.panel }))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.active_session_id = Some(sid);
                        let _ = this.send_command(BridgeCommand::SubscribeThread {
                            thread_id: s_thread,
                        });
                        cx.notify();
                    }))
                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                    .text_color(color(p.text))
                    .child(format!("{}{taint}", s.title)),
            );
        }

        if let Some(session) = active {
            let host_id = self
                .state
                .hosts
                .first()
                .map_or_else(HostId::new_v4, |h| h.host_id);
            let key = DraftKey {
                account_id: self.state.account_id.clone(),
                profile_id: self.state.ps.active_profile_id,
                host_id,
                workspace_id: self.state.active_workspace_id,
                session_id: session.session_id,
                thread_id: session.thread_id,
            };
            let quarantined = self.state.ps.fence.quarantine_active
                || self.state.ps.fence.sends_suspended
                || self.state.ps.fence.is_thread_quarantined(session.thread_id);
            let draft_text = if quarantined {
                String::new()
            } else {
                self.state.draft_for(&key).to_owned()
            };
            let delivery_label = if quarantined {
                "Verifying access — sends suspended"
            } else {
                match self.state.chat_delivery.get(&key) {
                    Some(ChatDeliveryState::Sending { .. }) => "Sending…",
                    Some(ChatDeliveryState::Delivered { .. }) => "Delivered",
                    Some(ChatDeliveryState::Failed { .. }) => "Failed — safe to retry",
                    Some(ChatDeliveryState::UnknownReceipt { .. }) => {
                        "Unknown receipt — retry reuses CommandId"
                    }
                    _ => "Draft ready",
                }
            };
            let turns = if quarantined {
                None
            } else {
                self.state.thread_turns.get(&session.thread_id)
            };
            if let Some(turn_list) = turns
                && !turn_list.is_empty()
            {
                let mut tbox = div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.canvas))
                    .border_1()
                    .border_color(color(p.border))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_4))
                    .child(section_label(
                        &format!("Transcript ({})", turn_list.len()),
                        p,
                        scale,
                    ));
                for turn in turn_list {
                    tbox = tbox.child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.text))
                            .child(turn.text.clone()),
                    );
                }
                root = root.child(tbox);
            }

            let thread_id = session.thread_id;
            let send_key = key.clone();
            let send_text = draft_text.clone();
            root = root.child(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.panel))
                    .border_1()
                    .border_color(color(p.border_strong))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_8))
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                            .text_color(color(p.secondary))
                            .child(format!("Composer · {delivery_label}")),
                    )
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.text))
                            .child(if draft_text.is_empty() {
                                "(no draft text)".to_owned()
                            } else {
                                draft_text
                            }),
                    )
                    .child(
                        toolbar_button("chat-send", "Send (⌘Return)", p, scale).on_click(
                            cx.listener(move |this, _, _, cx| {
                                if !this.state.synced {
                                    this.state.status_banner = Some(
                                        "Reconnect sync in progress — wait before sending."
                                            .to_owned(),
                                    );
                                } else if !send_text.is_empty() {
                                    if let Some(command_id) =
                                        this.state.begin_chat_send(send_key.clone())
                                    {
                                        if let Err(err) =
                                            this.send_command(BridgeCommand::SendChatMessage {
                                                command_id,
                                                thread_id,
                                                text: send_text.clone(),
                                            })
                                        {
                                            this.state.record_chat_unknown_receipt(
                                                &send_key, command_id, err,
                                            );
                                        }
                                    } else {
                                        this.state.status_banner = Some(
                                            "Wait for pending send or reconcile unknown delivery before resending edited text."
                                                .to_owned(),
                                        );
                                    }
                                }
                                cx.notify();
                            }),
                        ),
                    ),
            );
        }

        root
    }

    fn render_docs(&self, p: ThemePalette, scale: f32, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading("Docs / Vaults", p, scale))
                .child(
                    div()
                        .flex()
                        .gap(px(SPACE_4))
                        .child(
                            tab_chip(
                                "docs-mounts",
                                "Always-accessible Mounts",
                                self.state.docs_root == DocsRoot::MountedDirs,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.docs_root = DocsRoot::MountedDirs;
                                this.state.selected_doc_id = None;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "docs-ws",
                                "Workspace Docs",
                                self.state.docs_root == DocsRoot::WorkspaceDocs,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.docs_root = DocsRoot::WorkspaceDocs;
                                this.state.selected_doc_id = None;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "docs-me",
                                "Only me",
                                self.state.docs_root == DocsRoot::OnlyMe,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.docs_root = DocsRoot::OnlyMe;
                                this.state.selected_doc_id = None;
                                cx.notify();
                            })),
                        ),
                ),
        );

        if let Some(notice) = &self.state.revoked_notice {
            root = root.child(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.danger_bg))
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.danger))
                    .child(notice.clone()),
            );
        }

        if !self.state.engram_available {
            let note = self
                .state
                .engram_status_note
                .as_deref()
                .unwrap_or("engram unavailable");
            return root.child(empty_state(
                "engram unavailable",
                &format!("Docs gateway reported: {note}. Soma Node Issues and Chat remain usable."),
                p,
                scale,
            ));
        }

        let filtered: Vec<_> = self
            .state
            .docs
            .iter()
            .filter(|d| match (self.state.docs_root, &d.scope) {
                (DocsRoot::MountedDirs, DocumentScope::Mounted { .. }) => true,
                (DocsRoot::WorkspaceDocs, DocumentScope::Workspace { workspace_id, .. }) => {
                    self.state.active_workspace_id.is_none()
                        || self.state.active_workspace_id == Some(*workspace_id)
                }
                _ => false,
            })
            .collect();

        if filtered.is_empty() {
            let detail = if self.state.docs_root == DocsRoot::OnlyMe {
                "Private Only-me scope endpoint unavailable (§7 fallback)."
            } else {
                "No documents in this Vault root."
            };
            return root.child(empty_state("No documents", detail, p, scale));
        }

        for doc in &filtered {
            let doc_id = doc.doc_id;
            let ws_id = self.state.active_workspace_id;
            let selected = self.state.selected_doc_id == Some(doc_id);
            root = root.child(
                div()
                    .id(SharedString::from(format!("doc-{doc_id}")))
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(if selected { p.selection } else { p.panel }))
                    .border_1()
                    .border_color(color(if selected { p.focus_ring } else { p.border }))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.selected_doc_id = Some(doc_id);
                        let _ = this.send_command(BridgeCommand::LoadDoc {
                            doc_id,
                            workspace_id: ws_id,
                        });
                        cx.notify();
                    }))
                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                    .text_color(color(p.text))
                    .child(format!("{} (rev {})", doc.title, doc.revision)),
            );
        }
        if let Some(doc_id) = self.state.selected_doc_id
            && filtered.iter().any(|d| d.doc_id == doc_id)
            && let Some(body) = self.state.doc_cache.get(&doc_id)
        {
            root = root.child(info_card("Document Inspector", body, p, scale));
        }
        root
    }

    fn render_views(
        &self,
        p: ThemePalette,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading("Views", p, scale))
                .child(
                    div()
                        .flex()
                        .gap(px(SPACE_4))
                        .child(
                            tab_chip(
                                "view-my",
                                "My Issues",
                                self.state.builtin_view == BuiltinView::MyIssues,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.builtin_view = BuiltinView::MyIssues;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "view-working",
                                "Working",
                                self.state.builtin_view == BuiltinView::Working,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.builtin_view = BuiltinView::Working;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "view-all",
                                "All Issues",
                                self.state.builtin_view == BuiltinView::AllIssues,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.builtin_view = BuiltinView::AllIssues;
                                cx.notify();
                            })),
                        )
                        .child(
                            toolbar_button(
                                "toggle-list-board",
                                match self.state.focused_issue_mode {
                                    IssueViewMode::List => "Board (v)",
                                    IssueViewMode::Board => "List (v)",
                                },
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.focused_issue_mode =
                                    this.state.focused_issue_mode.toggle();
                                cx.notify();
                            })),
                        ),
                ),
        );

        let filter = self.state.issue_filter.to_ascii_lowercase();
        let issues: Vec<_> = self
            .state
            .issues
            .values()
            .filter(|i| match self.state.builtin_view {
                BuiltinView::Working => self.state.is_issue_in_progress(i),
                BuiltinView::MyIssues => i
                    .properties
                    .get("assignee")
                    .is_some_and(|a| a == &self.state.account_id),
                BuiltinView::AllIssues => true,
            })
            .filter(|i| {
                filter.is_empty()
                    || i.title.to_ascii_lowercase().contains(&filter)
                    || i.key.as_str().to_ascii_lowercase().contains(&filter)
            })
            .collect();

        if issues.is_empty() {
            return root.child(empty_state(
                "No issues",
                "Press c to create an issue on the local Soma Node.",
                p,
                scale,
            ));
        }

        if self.state.focused_issue_mode == IssueViewMode::Board {
            let mut cols: Vec<String> = Vec::new();
            for wf in self.state.workflows.values() {
                let mut sorted = wf.columns.clone();
                sorted.sort_by_key(|c| c.position);
                for c in sorted {
                    if !cols.contains(&c.key) {
                        cols.push(c.key);
                    }
                }
            }
            for issue in &issues {
                if !cols.contains(&issue.status) {
                    cols.push(issue.status.clone());
                }
            }
            let mut board = div().flex().flex_row().gap(px(SPACE_12));
            for col in cols {
                let lane_status = col.clone();
                let mut lane = div()
                    .id(SharedString::from(format!("vlane-{col}")))
                    .w(px(280.0))
                    .p(px(SPACE_8))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.panel))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_8))
                    .on_drop(cx.listener(move |this, drag: &DragIssue, _, cx| {
                        if drag.from_status != lane_status {
                            if this.state.synced {
                                let _ = this.send_command(BridgeCommand::PreviewTransition {
                                    issue_id: drag.issue_id,
                                    base_revision: drag.base_revision,
                                    from_status: drag.from_status.clone(),
                                    to_status: lane_status.clone(),
                                });
                            } else {
                                this.state.status_banner = Some(
                                    "Reconnect sync in progress — wait before moving issues."
                                        .to_owned(),
                                );
                            }
                            cx.notify();
                        }
                    }))
                    .child(section_label(&col, p, scale));
                for issue in issues.iter().filter(|i| i.status == col) {
                    let issue_id = issue.issue_id;
                    let drag_payload = DragIssue {
                        issue_id,
                        base_revision: issue.revision,
                        from_status: issue.status.clone(),
                        label: format!("{} {}", issue.key.as_str(), issue.title),
                    };
                    lane = lane.child(
                        div()
                            .id(SharedString::from(format!("b-{}", issue.key.as_str())))
                            .p(px(SPACE_8))
                            .rounded(px(CONTROL_RADIUS_PT))
                            .bg(color(p.canvas))
                            .border_1()
                            .border_color(color(p.border))
                            .cursor_pointer()
                            .on_drag(drag_payload, |drag, _, _, cx| cx.new(|_| drag.clone()))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_issue_and_subscribe(issue_id, false);
                                cx.notify();
                            }))
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.text))
                            .child(format!("{} {}", issue.key.as_str(), issue.title)),
                    );
                }
                board = board.child(lane);
            }
            return root.child(board);
        }

        for issue in issues {
            let issue_id = issue.issue_id;
            let selected = self.state.selected_issue_id == Some(issue_id);
            root = root.child(
                div()
                    .id(SharedString::from(format!("issue-{}", issue.key.as_str())))
                    .h(px(ROW_HEIGHT_PT * scale))
                    .px(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(if selected { p.selection } else { p.panel }))
                    .border_1()
                    .border_color(color(if selected { p.focus_ring } else { p.border }))
                    .flex()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_issue_and_subscribe(issue_id, false);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.text))
                            .child(format!("{}  {}", issue.key.as_str(), issue.title)),
                    )
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                            .text_color(color(p.secondary))
                            .child(format!(
                                "{} · {}",
                                issue.status,
                                priority_label(issue.priority)
                            )),
                    ),
            );
        }
        root
    }

    fn render_project(
        &self,
        pid: synapse::ids::ProjectId,
        p: ThemePalette,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let project = self.state.projects.iter().find(|pr| pr.project_id == pid);
        let project_name = project.map_or("Project", |pr| pr.name.as_str());
        let all_proj_issues: Vec<_> = self
            .state
            .issues
            .values()
            .filter(|i| i.project_id == pid)
            .collect();
        let proj_issues: Vec<_> = all_proj_issues
            .iter()
            .copied()
            .filter(|i| {
                self.state
                    .project_filter_priority
                    .is_none_or(|pr| i.priority == pr)
            })
            .collect();
        let wf = self.state.workflows.get(&pid);
        let progress_label = project_progress_percent(&all_proj_issues, wf)
            .map_or_else(|| "—".to_owned(), |pct| format!("{pct}%"));

        let mut root = div().flex().flex_col().flex_1().min_h_0().gap(px(SPACE_12));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading(&format!("# {project_name}"), p, scale))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(SPACE_4))
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                .text_color(color(p.secondary))
                                .child(format!("Progress: {progress_label}")),
                        )
                        .child(
                            toolbar_button(
                                "proj-focus-toggle",
                                if self.state.focused_board_list {
                                    "Split Chat"
                                } else {
                                    "Focus Board/List"
                                },
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.focused_board_list = !this.state.focused_board_list;
                                if this.state.focused_board_list
                                    && this.state.project_companion
                                        == ProjectCompanionView::Overview
                                {
                                    this.state.project_companion = ProjectCompanionView::Issues;
                                }
                                cx.notify();
                            })),
                        )
                        .when(self.state.layout() != PaneLayout::ThreePane, |row| {
                            row.child(
                                tab_chip(
                                    "proj-chat",
                                    "Chat",
                                    self.state.project_companion == ProjectCompanionView::Chat,
                                    p,
                                    scale,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.state.focused_board_list = false;
                                        this.state.project_companion = ProjectCompanionView::Chat;
                                        cx.notify();
                                    },
                                )),
                            )
                        })
                        .child(
                            tab_chip(
                                "proj-issues",
                                "Issues",
                                self.state.project_companion == ProjectCompanionView::Issues,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.project_companion = ProjectCompanionView::Issues;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "proj-overview",
                                "Overview",
                                self.state.project_companion == ProjectCompanionView::Overview,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.project_companion = ProjectCompanionView::Overview;
                                cx.notify();
                            })),
                        ),
                ),
        );

        if !self.state.focused_board_list
            && (self.state.layout() == PaneLayout::ThreePane
                || self.state.project_companion == ProjectCompanionView::Chat)
        {
            if let Some((binding, _)) = self.state.verified_project_chat(pid) {
                let audience = if binding.peer_tainted {
                    format!(
                        "Peer-tainted · Project: {project_name} · Private Lead Agent ({})",
                        binding.lead_display_name
                    )
                } else {
                    format!(
                        "Project: {project_name} · Private Lead Agent ({})",
                        binding.lead_display_name
                    )
                };
                let host_id = self
                    .state
                    .hosts
                    .first()
                    .map_or_else(HostId::new_v4, |h| h.host_id);
                let draft_key = DraftKey {
                    account_id: self.state.account_id.clone(),
                    profile_id: self.state.ps.active_profile_id,
                    host_id,
                    workspace_id: Some(binding.workspace_id),
                    session_id: binding.session_id,
                    thread_id: binding.thread_id,
                };
                let thread_id = binding.thread_id;
                let quarantined = self.state.ps.fence.quarantine_active
                    || self.state.ps.fence.sends_suspended
                    || self.state.ps.fence.is_thread_quarantined(thread_id);
                let draft = if quarantined {
                    "[Verifying access — draft hidden]".to_owned()
                } else {
                    self.state.draft_for(&draft_key).to_owned()
                };
                let delivery = if quarantined {
                    None
                } else {
                    self.state.chat_delivery.get(&draft_key).cloned()
                };
                let delivery_label = if quarantined {
                    "Verifying access — sends suspended"
                } else {
                    match &delivery {
                        Some(ChatDeliveryState::Idle) | None => "Ready",
                        Some(ChatDeliveryState::Sending { .. }) => "Sending...",
                        Some(ChatDeliveryState::Delivered { .. }) => "Delivered",
                        Some(
                            ChatDeliveryState::Failed { reason, .. }
                            | ChatDeliveryState::UnknownReceipt { reason, .. },
                        ) => reason.as_str(),
                    }
                };
                let turns: Vec<_> = if quarantined {
                    Vec::new()
                } else {
                    self.state
                        .thread_turns
                        .get(&thread_id)
                        .cloned()
                        .unwrap_or_default()
                };
                let mut transcript = div()
                    .id("proj-chat-transcript")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .gap(px(SPACE_8));
                if quarantined {
                    transcript = transcript.child(info_card(
                        "Verifying access",
                        "Project chat hidden until permissions are rechecked.",
                        p,
                        scale,
                    ));
                } else if turns.is_empty() {
                    transcript = transcript.child(info_card(
                        &audience,
                        "No messages yet. Start a private thread with this project's lead agent.",
                        p,
                        scale,
                    ));
                } else {
                    for turn in &turns {
                        let author = turn
                            .origin
                            .principal
                            .display_name
                            .as_deref()
                            .unwrap_or("Message");
                        transcript = transcript.child(info_card(author, &turn.text, p, scale));
                    }
                }
                if self.scroll_draft_to_tail.replace(false) {
                    self.draft_scroll_handle.scroll_to_bottom();
                }
                let composer_border = if self.state.compose_focused {
                    p.accent
                } else {
                    p.border
                };
                let composer_hint = if self.state.compose_focused {
                    "Composing · Esc/Tab to browse · Return newline · ⌘Return send"
                } else {
                    "Click or press e to compose · ⌘Return to send"
                };
                let send_draft_key = draft_key.clone();
                let send_text = draft.clone();
                root = root
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                    .text_color(color(p.secondary))
                                    .child(audience),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                    .text_color(color(p.secondary))
                                    .child(delivery_label.to_owned()),
                            ),
                    )
                    .child(transcript)
                    .child(
                        div()
                            .id("proj-chat-composer")
                            .flex_shrink_0()
                            .flex()
                            .flex_col()
                            .gap(px(SPACE_8))
                            .p(px(SPACE_12))
                            .rounded(px(8.0))
                            .bg(color(p.elevated))
                            .border_1()
                            .border_color(color(composer_border))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.compose_focused = true;
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .id("proj-chat-draft-scroll")
                                    .track_scroll(&self.draft_scroll_handle)
                                    .max_h(px(160.0))
                                    .overflow_y_scroll()
                                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                    .text_color(color(if draft.is_empty() {
                                        p.secondary
                                    } else {
                                        p.text
                                    }))
                                    .child(if draft.is_empty() {
                                        "Message private project lead...".to_owned()
                                    } else {
                                        draft
                                    }),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                            .text_color(color(p.secondary))
                                            .child(composer_hint),
                                    )
                                    .child(
                                        toolbar_button(
                                            "proj-chat-send",
                                            "Send (⌘Return)",
                                            p,
                                            scale,
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                if !send_text.is_empty() && this.state.synced {
                                                    if let Some(command_id) = this
                                                        .state
                                                        .begin_chat_send(send_draft_key.clone())
                                                        && let Err(err) = this.send_command(
                                                            BridgeCommand::SendChatMessage {
                                                                command_id,
                                                                thread_id,
                                                                text: send_text.clone(),
                                                            },
                                                        )
                                                    {
                                                        this.state.record_chat_unknown_receipt(
                                                            &send_draft_key,
                                                            command_id,
                                                            err,
                                                        );
                                                    }
                                                    cx.notify();
                                                }
                                            }),
                                        ),
                                    ),
                            ),
                    );
            } else {
                root = root.child(info_card(
                    "Lead Agent Chat",
                    "No verified private project thread binding is available from somad for your account; sending is disabled here so messages cannot route to an unrelated session. Use Chat in the sidebar for standing sessions.",
                    p,
                    scale,
                ));
            }
            return root;
        }

        if self.state.project_companion == ProjectCompanionView::Overview {
            let res_count = project.map_or(0, |pr| pr.resources.len());
            root = root.child(info_card(
                "Project Overview",
                &format!(
                    "{} issue(s) · Progress: {progress_label} · {res_count} resource(s)",
                    all_proj_issues.len()
                ),
                p,
                scale,
            ));
            if let Some((binding, _)) = self.state.verified_project_chat(pid) {
                let audience = if binding.peer_tainted {
                    format!(
                        "Peer-tainted · Project: {} · Private Lead Agent ({})",
                        project.map_or("Project", |pr| pr.name.as_str()),
                        binding.lead_display_name
                    )
                } else {
                    format!(
                        "Project: {} · Private Lead Agent ({})",
                        project.map_or("Project", |pr| pr.name.as_str()),
                        binding.lead_display_name
                    )
                };
                let host_id = self
                    .state
                    .hosts
                    .first()
                    .map_or_else(HostId::new_v4, |h| h.host_id);
                let draft_key = DraftKey {
                    account_id: self.state.account_id.clone(),
                    profile_id: self.state.ps.active_profile_id,
                    host_id,
                    workspace_id: Some(binding.workspace_id),
                    session_id: binding.session_id,
                    thread_id: binding.thread_id,
                };
                let quarantined = self.state.ps.fence.quarantine_active
                    || self.state.ps.fence.sends_suspended
                    || self.state.ps.fence.is_thread_quarantined(binding.thread_id);
                if quarantined {
                    root = root.child(info_card(
                        "Verifying access",
                        "Project chat hidden until permissions are rechecked.",
                        p,
                        scale,
                    ));
                } else {
                    let draft = self.state.draft_for(&draft_key);
                    let turn_count = self
                        .state
                        .thread_turns
                        .get(&binding.thread_id)
                        .map_or(0, Vec::len);
                    let mode_hint = if self.state.compose_focused {
                        "Composing (Esc/Tab to browse · ⌘Return to send)"
                    } else {
                        "Press e to compose · ⌘Return to send"
                    };
                    root = root.child(info_card(
                        &audience,
                        &format!("{turn_count} turn(s) · Draft: \"{draft}\" · {mode_hint}"),
                        p,
                        scale,
                    ));
                }
            } else {
                root = root.child(info_card(
                    "Lead Agent Chat",
                    "No verified private project thread binding is available from somad for your account; sending is disabled here so messages cannot route to an unrelated session. Use Chat in the sidebar for standing sessions.",
                    p,
                    scale,
                ));
            }
            return root;
        }

        root = root.child(
            div()
                .flex()
                .items_center()
                .gap(px(SPACE_4))
                .child(
                    tab_chip(
                        "pf-all",
                        "All",
                        self.state.project_filter_priority.is_none(),
                        p,
                        scale,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.project_filter_priority = None;
                        cx.notify();
                    })),
                )
                .child(
                    tab_chip(
                        "pf-high",
                        "High",
                        self.state.project_filter_priority
                            == Some(synapse::somad::IssuePriority::High),
                        p,
                        scale,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.project_filter_priority =
                            Some(synapse::somad::IssuePriority::High);
                        cx.notify();
                    })),
                )
                .child(
                    tab_chip(
                        "pf-medium",
                        "Medium",
                        self.state.project_filter_priority
                            == Some(synapse::somad::IssuePriority::Medium),
                        p,
                        scale,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.project_filter_priority =
                            Some(synapse::somad::IssuePriority::Medium);
                        cx.notify();
                    })),
                )
                .child(
                    tab_chip(
                        "pf-low",
                        "Low",
                        self.state.project_filter_priority
                            == Some(synapse::somad::IssuePriority::Low),
                        p,
                        scale,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.project_filter_priority =
                            Some(synapse::somad::IssuePriority::Low);
                        cx.notify();
                    })),
                ),
        );

        let lanes = self.state.ordered_workflow_lanes(pid);
        let active_issue_mode = if self.state.focused_board_list {
            self.state.focused_issue_mode
        } else {
            self.state.companion_issue_mode
        };
        if active_issue_mode == IssueViewMode::Board && !lanes.is_empty() {
            let mut board = div().flex().flex_row().gap(px(SPACE_12));
            for (key, label, starts_run) in &lanes {
                let lane_status = key.clone();
                let mut lane = div()
                    .id(SharedString::from(format!("lane-{key}")))
                    .w(px(280.0))
                    .p(px(SPACE_8))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.panel))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_8))
                    .on_drop(cx.listener(move |this, drag: &DragIssue, _, cx| {
                        if drag.from_status != lane_status {
                            if this.state.synced {
                                let _ = this.send_command(BridgeCommand::PreviewTransition {
                                    issue_id: drag.issue_id,
                                    base_revision: drag.base_revision,
                                    from_status: drag.from_status.clone(),
                                    to_status: lane_status.clone(),
                                });
                            } else {
                                this.state.status_banner = Some(
                                    "Reconnect sync in progress — wait before moving issues."
                                        .to_owned(),
                                );
                            }
                            cx.notify();
                        }
                    }))
                    .child(section_label(
                        &if *starts_run {
                            format!("{label} [starts run]")
                        } else {
                            label.clone()
                        },
                        p,
                        scale,
                    ));
                for issue in proj_issues.iter().filter(|i| &i.status == key) {
                    let issue_id = issue.issue_id;
                    let drag_payload = DragIssue {
                        issue_id,
                        base_revision: issue.revision,
                        from_status: issue.status.clone(),
                        label: format!("{} {}", issue.key.as_str(), issue.title),
                    };
                    let allowed = self.state.allowed_transitions(issue_id);
                    let mut card = div()
                        .id(SharedString::from(format!("pb-{}", issue.key.as_str())))
                        .p(px(SPACE_8))
                        .rounded(px(CONTROL_RADIUS_PT))
                        .bg(color(p.canvas))
                        .border_1()
                        .border_color(color(p.border))
                        .flex()
                        .flex_col()
                        .gap(px(SPACE_4))
                        .cursor_pointer()
                        .on_drag(drag_payload, |drag, _, _, cx| cx.new(|_| drag.clone()))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.open_issue_and_subscribe(issue_id, true);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(format!("{} {}", issue.key.as_str(), issue.title)),
                        );
                    if !allowed.is_empty() {
                        let base_revision = issue.revision;
                        let from_status = issue.status.clone();
                        let mut mv_row = div().flex().flex_wrap().gap(px(SPACE_4));
                        for (target, _label, _starts_run) in allowed {
                            let t_key = target.clone();
                            let from_key = from_status.clone();
                            mv_row = mv_row.child(
                                toolbar_button(
                                    SharedString::from(format!(
                                        "bmv-{}-{target}",
                                        issue.key.as_str()
                                    )),
                                    format!("→ {target}"),
                                    p,
                                    scale,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if this.state.synced {
                                            let _ = this.send_command(
                                                BridgeCommand::PreviewTransition {
                                                    issue_id,
                                                    base_revision,
                                                    from_status: from_key.clone(),
                                                    to_status: t_key.clone(),
                                                },
                                            );
                                        } else {
                                            this.state.status_banner = Some(
                                                "Reconnect sync in progress — wait before moving issues."
                                                    .to_owned(),
                                            );
                                        }
                                        cx.notify();
                                    },
                                )),
                            );
                        }
                        card = card.child(mv_row);
                    }
                    lane = lane.child(card);
                }
                board = board.child(lane);
            }
            return root.child(board);
        }

        if proj_issues.is_empty() {
            return root.child(empty_state(
                "No issues in this project",
                "Workflow lanes preserve server-defined order. Press v to toggle List/Board.",
                p,
                scale,
            ));
        }

        for issue in proj_issues {
            let issue_id = issue.issue_id;
            let allowed = self.state.allowed_transitions(issue_id);
            let mut row = div()
                .id(SharedString::from(format!(
                    "p-issue-{}",
                    issue.key.as_str()
                )))
                .min_h(px(ROW_HEIGHT_PT * scale))
                .px(px(SPACE_12))
                .rounded(px(CONTROL_RADIUS_PT))
                .bg(color(p.panel))
                .flex()
                .items_center()
                .justify_between()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.open_issue_and_subscribe(issue_id, true);
                    cx.notify();
                }))
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                        .text_color(color(p.text))
                        .child(format!(
                            "{}  {}  [{}]",
                            issue.key.as_str(),
                            issue.title,
                            issue.status
                        )),
                );
            if !allowed.is_empty() {
                let rev = issue.revision;
                let from_status = issue.status.clone();
                let mut btns = div().flex().gap(px(SPACE_4));
                for (target, _label, _starts_run) in allowed {
                    let t_label = format!("→ {target}");
                    let t_key = target.clone();
                    let from_key = from_status.clone();
                    btns = btns.child(
                        toolbar_button(
                            SharedString::from(format!("mv-{}-{target}", issue.key.as_str())),
                            t_label,
                            p,
                            scale,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if this.state.synced {
                                let _ = this.send_command(BridgeCommand::PreviewTransition {
                                    issue_id,
                                    base_revision: rev,
                                    from_status: from_key.clone(),
                                    to_status: t_key.clone(),
                                });
                            } else {
                                this.state.status_banner = Some(
                                    "Reconnect sync in progress — wait before moving issues."
                                        .to_owned(),
                                );
                            }
                            cx.notify();
                        })),
                    );
                }
                row = row.child(btns);
            }
            root = root.child(row);
        }
        root
    }

    fn render_roster(
        &self,
        p: ThemePalette,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading("Agents & Squads", p, scale))
                .child(
                    div()
                        .flex()
                        .gap(px(SPACE_4))
                        .child(
                            tab_chip(
                                "roster-agents",
                                "Agents",
                                self.state.roster_tab == RosterTab::Agents,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.roster_tab = RosterTab::Agents;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "roster-squads",
                                "Squads",
                                self.state.roster_tab == RosterTab::Squads,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.roster_tab = RosterTab::Squads;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "roster-skills",
                                "Skills",
                                self.state.roster_tab == RosterTab::Skills,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.roster_tab = RosterTab::Skills;
                                cx.notify();
                            })),
                        ),
                ),
        );

        match self.state.roster_tab {
            RosterTab::Agents => {
                if self.state.bots.is_empty() {
                    root = root.child(empty_state(
                        "No agents registered",
                        "Inspecting roster never dispatches work.",
                        p,
                        scale,
                    ));
                } else {
                    for bot in &self.state.bots {
                        let selected = self.state.selected_bot_id == Some(bot.bot_id);
                        let caps = if bot.capabilities.is_empty() {
                            "none".to_owned()
                        } else {
                            bot.capabilities
                                .iter()
                                .map(|c| format!("{c:?}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        root = root.child(
                            div()
                                .id(SharedString::from(format!("bot-{}", bot.bot_id)))
                                .p(px(SPACE_12))
                                .rounded(px(CONTROL_RADIUS_PT))
                                .bg(color(if selected { p.selection } else { p.panel }))
                                .border_1()
                                .border_color(color(if selected { p.focus_ring } else { p.border }))
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(format!(
                                    "{} ({}) · Availability: {:?} · Capabilities: {caps} · Workload: Unknown (unavailable)",
                                    bot.display_name,
                                    bot.address.as_str(),
                                    bot.presence
                                )),
                        );
                    }
                }
            }
            RosterTab::Squads => {
                if self.state.squads.is_empty() {
                    root = root.child(empty_state(
                        "No squads configured",
                        "Squads define leader-assigns or direct-handoff modes.",
                        p,
                        scale,
                    ));
                } else {
                    for sq in &self.state.squads {
                        root = root.child(
                            div()
                                .p(px(SPACE_12))
                                .rounded(px(CONTROL_RADIUS_PT))
                                .bg(color(p.panel))
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(format!(
                                    "{} · mode: {:?} · {} members",
                                    sq.name,
                                    sq.mode,
                                    sq.member_bot_ids.len()
                                )),
                        );
                    }
                }
            }
            RosterTab::Skills => {
                root = root.child(empty_state(
                    "Skills endpoint unavailable",
                    "Fallback per §7: SKILL.md bundle introspection is not yet exposed by this node.",
                    p,
                    scale,
                ));
            }
        }
        root
    }

    fn render_autopilot(
        &self,
        p: ThemePalette,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading("Autopilot", p, scale))
                .child(
                    div()
                        .flex()
                        .gap(px(SPACE_4))
                        .child(
                            tab_chip(
                                "auto-sched",
                                "Schedules & Webhooks",
                                self.state.autopilot_tab == AutopilotTab::SchedulesWebhooks,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.autopilot_tab = AutopilotTab::SchedulesWebhooks;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "auto-wake",
                                "Issue Wakeups",
                                self.state.autopilot_tab == AutopilotTab::IssueWakeups,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.autopilot_tab = AutopilotTab::IssueWakeups;
                                cx.notify();
                            })),
                        ),
                ),
        );

        if self.state.autopilot_tab == AutopilotTab::IssueWakeups {
            return root.child(empty_state(
                "Issue wakeups endpoint unavailable",
                "Fallback per §7: wakeup introspection is not yet exposed by this node.",
                p,
                scale,
            ));
        }

        if self.state.autopilots.is_empty() {
            return root.child(empty_state(
                "No autopilots configured",
                "History unavailable when replay endpoints are absent (§7 fallback).",
                p,
                scale,
            ));
        }

        for ap in &self.state.autopilots {
            root = root.child(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.panel))
                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                    .text_color(color(p.text))
                    .child(format!(
                        "{} · {} · {}",
                        ap.name,
                        ap.trigger,
                        if ap.enabled { "Enabled" } else { "Paused" }
                    )),
            );
        }
        root
    }

    fn render_settings(
        &self,
        p: ThemePalette,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading("Settings", p, scale))
                .child(
                    div()
                        .flex()
                        .gap(px(SPACE_4))
                        .child(
                            tab_chip(
                                "set-account",
                                "Account",
                                self.state.settings_section == SettingsSection::Account,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.settings_section = SettingsSection::Account;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "set-ws",
                                "Workspace",
                                self.state.settings_section == SettingsSection::Workspace,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.settings_section = SettingsSection::Workspace;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "set-infra",
                                "Infrastructure",
                                self.state.settings_section == SettingsSection::Infrastructure,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.settings_section = SettingsSection::Infrastructure;
                                cx.notify();
                            })),
                        ),
                ),
        );

        match self.state.settings_section {
            SettingsSection::Account => {
                root = root
                    .child(info_card(
                        "Appearance",
                        &format!(
                            "Theme: {} · Text scale: {:.0}%",
                            self.state.theme.label(),
                            self.state.text_scale * 100.0
                        ),
                        p,
                        scale,
                    ))
                    .child(
                        div()
                            .flex()
                            .gap(px(SPACE_8))
                            .child(toolbar_button("scale-100", "100%", p, scale).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.state.text_scale = 1.0;
                                    cx.notify();
                                }),
                            ))
                            .child(toolbar_button("scale-200", "200%", p, scale).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.state.text_scale = 2.0;
                                    cx.notify();
                                }),
                            ))
                            .child(
                                toolbar_button(
                                    "toggle-transparency",
                                    if self.state.reduce_transparency {
                                        "Transparency: Reduced"
                                    } else {
                                        "Transparency: Default"
                                    },
                                    p,
                                    scale,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.state.reduce_transparency =
                                            !this.state.reduce_transparency;
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                toolbar_button(
                                    "toggle-motion",
                                    if self.state.reduce_motion {
                                        "Motion: Reduced"
                                    } else {
                                        "Motion: Default"
                                    },
                                    p,
                                    scale,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.state.reduce_motion = !this.state.reduce_motion;
                                        cx.notify();
                                    },
                                )),
                            ),
                    );
            }
            SettingsSection::Workspace => {
                let ws_name = self
                    .state
                    .active_workspace_id
                    .and_then(|wid| self.state.workspaces.iter().find(|w| w.workspace_id == wid))
                    .or_else(|| self.state.workspaces.first())
                    .map_or("Default", |w| w.display_name.as_str());
                root = root.child(info_card(
                    "Active Workspace",
                    &format!("{ws_name} on local Soma Node (no cloud billing/PATs)."),
                    p,
                    scale,
                ));
            }
            SettingsSection::Infrastructure => {
                root = root.child(
                    div()
                        .flex()
                        .gap(px(SPACE_4))
                        .child(
                            tab_chip(
                                "infra-nodes",
                                "Soma Nodes",
                                self.state.infra_page == InfraPage::SomaNodes,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.infra_page = InfraPage::SomaNodes;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "infra-circles",
                                "Circles",
                                self.state.infra_page == InfraPage::Circles,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.infra_page = InfraPage::Circles;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "infra-vaults",
                                "Vaults",
                                self.state.infra_page == InfraPage::Vaults,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.infra_page = InfraPage::Vaults;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "infra-peers",
                                "Peer Grants",
                                self.state.infra_page == InfraPage::PeerGrants,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.infra_page = InfraPage::PeerGrants;
                                cx.notify();
                            })),
                        )
                        .child(
                            tab_chip(
                                "infra-ts",
                                "Tailscale",
                                self.state.infra_page == InfraPage::TailscaleStatus,
                                p,
                                scale,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.infra_page = InfraPage::TailscaleStatus;
                                cx.notify();
                            })),
                        ),
                );
                let (title, detail) = match self.state.infra_page {
                    InfraPage::SomaNodes => (
                        "Local Soma Node",
                        format!(
                            "{} · {} known host(s) · Unix socket transport only",
                            self.state.node.pill_label(),
                            self.state.hosts.len()
                        ),
                    ),
                    InfraPage::Circles => (
                        "Circles",
                        "Introspection endpoint unavailable (§7 fallback): showing read-only summary.".to_owned(),
                    ),
                    InfraPage::Vaults => (
                        "Vaults",
                        format!(
                            "Engram available: {} · {} mount(s)",
                            self.state.engram_available,
                            self.state.mounts.len()
                        ),
                    ),
                    InfraPage::PeerGrants => (
                        "Peer Grants",
                        format!(
                            "{} peer host(s) known · Grant detail introspection unavailable (§7 fallback).",
                            self.state.peer_count
                        ),
                    ),
                    InfraPage::TailscaleStatus => (
                        "Tailscale Status",
                        "Introspection endpoint unavailable (§7 fallback): Tailscale runs node-to-node.".to_owned(),
                    ),
                };
                root = root.child(info_card(title, &detail, p, scale));
            }
        }
        root
    }

    fn render_issue_detail_content(
        &self,
        p: ThemePalette,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut col = div().flex().flex_col().gap(px(SPACE_12));
        if let Some(issue_id) = self.state.inspector_issue_id
            && let Some(issue) = self.state.issues.get(&issue_id)
        {
            col = col
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(heading(issue.key.as_str(), p, scale))
                        .child(
                            toolbar_button("close-insp", "Back (Esc)", p, scale).on_click(
                                cx.listener(move |this, _, _, cx| {
                                    this.close_detail_and_unsubscribe();
                                    cx.notify();
                                }),
                            ),
                        ),
                )
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                        .text_color(color(p.text))
                        .child(issue.title.clone()),
                )
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                        .text_color(color(p.secondary))
                        .child(format!(
                            "Status: {} · Priority: {} · rev {}",
                            issue.status,
                            priority_label(issue.priority),
                            issue.revision
                        )),
                );

            if let Some(comments) = self.state.comments.get(&issue_id)
                && !comments.is_empty()
            {
                let mut cbox = div()
                    .p(px(SPACE_8))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.canvas))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_4))
                    .child(section_label(
                        &format!("Comments ({})", comments.len()),
                        p,
                        scale,
                    ));
                for c in comments {
                    cbox = cbox.child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.text))
                            .child(c.body.clone()),
                    );
                }
                col = col.child(cbox);
            }

            let run_opt = self.state.runs.values().find(|r| r.issue_id == issue_id);
            if let Some(run) = run_opt {
                let run_id = run.run_id;
                let buf = self.state.run_logs.get(&run_id);
                let status_label = match buf {
                    Some(b) if !b.follow_tail => {
                        format!("[PAUSED +{}] Press f to resume", b.unseen_while_paused)
                    }
                    Some(_) => "[FOLLOW]".to_owned(),
                    None => "No log stream subscribed".to_owned(),
                };
                let mut log_box = div()
                    .p(px(SPACE_8))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.canvas))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_4))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                    .text_color(color(p.secondary))
                                    .child(format!("Run {:?} · {status_label}", run.state)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(SPACE_4))
                                    .child(toolbar_button("log-older", "Older", p, scale).on_click(
                                        cx.listener(move |this, _, _, cx| {
                                            if let Some(b) = this.state.run_logs.get_mut(&run_id) {
                                                let cur = b
                                                    .scroll_anchor_seq
                                                    .or_else(|| b.lines.back().map(|l| l.run_seq))
                                                    .unwrap_or(0);
                                                let min_seq =
                                                    b.lines.front().map_or(0, |l| l.run_seq);
                                                b.pause_at(cur.saturating_sub(10).max(min_seq));
                                            }
                                            cx.notify();
                                        }),
                                    ))
                                    .child(toolbar_button("log-newer", "Newer", p, scale).on_click(
                                        cx.listener(move |this, _, _, cx| {
                                            if let Some(b) = this.state.run_logs.get_mut(&run_id) {
                                                let max_seq =
                                                    b.lines.back().map_or(0, |l| l.run_seq);
                                                let cur = b.scroll_anchor_seq.unwrap_or(max_seq);
                                                let next = cur.saturating_add(10).min(max_seq);
                                                if next >= max_seq {
                                                    b.resume_tail();
                                                } else {
                                                    b.pause_at(next);
                                                }
                                            }
                                            cx.notify();
                                        }),
                                    ))
                                    .child(
                                        toolbar_button(
                                            "toggle-log-follow",
                                            match buf {
                                                Some(b) if !b.follow_tail => "Resume (f)",
                                                _ => "Pause",
                                            },
                                            p,
                                            scale,
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                if let Some(b) =
                                                    this.state.run_logs.get_mut(&run_id)
                                                {
                                                    if b.follow_tail {
                                                        if let Some(last) = b.lines.back() {
                                                            let seq = last.run_seq;
                                                            b.pause_at(seq);
                                                        }
                                                    } else {
                                                        b.resume_tail();
                                                    }
                                                }
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .child(
                                        toolbar_button("sub-run-log", "Load log", p, scale)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let _ = this.send_command(
                                                    BridgeCommand::SubscribeRunLog { run_id },
                                                );
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    );
                if let Some(b) = buf {
                    let query = self.state.log_search_query.clone();
                    let search_label = if query.is_empty() {
                        if self.state.log_search_focused {
                            "Search log: _".to_owned()
                        } else {
                            "Search log...".to_owned()
                        }
                    } else {
                        format!("Search: {query}")
                    };
                    log_box = log_box.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(SPACE_4))
                            .child(
                                toolbar_button("log-search-focus", search_label, p, scale)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.log_search_focused =
                                            !this.state.log_search_focused;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                toolbar_button("log-search-clear", "Clear", p, scale).on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.state.log_search_query.clear();
                                        this.state.log_search_focused = false;
                                        cx.notify();
                                    }),
                                ),
                            ),
                    );
                    if b.evicted_count > 0 {
                        log_box = log_box.child(
                            div()
                                .text_size(px(scaled_pt(TYPE_MONO_PT, scale)))
                                .text_color(color(p.secondary))
                                .child(format!("— {} earlier events evicted —", b.evicted_count)),
                        );
                    }
                    if b.unavailable_count() > 0 {
                        log_box = log_box.child(
                            div()
                                .text_size(px(scaled_pt(TYPE_MONO_PT, scale)))
                                .text_color(color(p.warning))
                                .child(format!("— {} events unavailable —", b.unavailable_count())),
                        );
                    }
                    let anchor_opt = if b.follow_tail {
                        None
                    } else {
                        b.scroll_anchor_seq
                    };
                    let mut visible: Vec<_> = if !query.is_empty() {
                        b.search(&query)
                            .into_iter()
                            .filter(|l| anchor_opt.is_none_or(|a| l.run_seq <= a))
                            .rev()
                            .take(20)
                            .collect()
                    } else if let Some(anchor) = anchor_opt {
                        b.lines
                            .iter()
                            .filter(|l| l.run_seq <= anchor)
                            .rev()
                            .take(20)
                            .collect()
                    } else {
                        b.lines.iter().rev().take(20).collect()
                    };
                    visible.reverse();
                    for line in visible {
                        log_box = log_box.child(
                            div()
                                .text_size(px(scaled_pt(TYPE_MONO_PT, scale)))
                                .text_color(color(p.text))
                                .child(line.text.clone()),
                        );
                    }
                }
                col = col.child(log_box);
            } else {
                col = col.child(empty_state(
                    "No runs attached",
                    "Start a run to stream live logs here inside the inspector.",
                    p,
                    scale,
                ));
            }
        }
        col
    }

    fn render_inspector(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let scale = self.state.text_scale;
        let mut insp = div()
            .id("inspector-pane")
            .w(px(INSPECTOR_WIDTH_PT))
            .h_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .bg(color(p.panel))
            .border_l_1()
            .border_color(color(p.border))
            .p(px(SPACE_16))
            .gap(px(SPACE_12));

        if self.state.inspector_issue_id.is_some() {
            insp = insp.child(self.render_issue_detail_content(p, scale, cx));
        } else if let Destination::Project(pid) = self.state.destination {
            let proj = self.state.projects.iter().find(|pr| pr.project_id == pid);
            let proj_name = proj.map_or("Project", |pr| pr.name.as_str());
            let all_issues: Vec<_> = self
                .state
                .issues
                .values()
                .filter(|i| i.project_id == pid)
                .collect();
            let mode = if self.state.focused_board_list {
                self.state.focused_issue_mode
            } else {
                self.state.companion_issue_mode
            };
            insp = insp
                .child(heading(&format!("{proj_name} Companion"), p, scale))
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                        .text_color(color(p.secondary))
                        .child(format!(
                            "{mode:?} · {} issue(s) · Press v to toggle",
                            all_issues.len()
                        )),
                );
            if self.state.project_companion == ProjectCompanionView::Overview {
                let res_count = proj.map_or(0, |pr| pr.resources.len());
                insp = insp.child(info_card(
                    "Overview",
                    &format!("{} issue(s) · {res_count} resource(s)", all_issues.len()),
                    p,
                    scale,
                ));
            } else if all_issues.is_empty() {
                insp = insp.child(info_card(
                    "Issues",
                    "No issues in this project yet.",
                    p,
                    scale,
                ));
            } else if mode == IssueViewMode::Board {
                let lanes: Vec<(String, String)> = self
                    .state
                    .workflows
                    .get(&pid)
                    .map(|wf| {
                        let mut cols = wf.columns.clone();
                        cols.sort_by_key(|c| c.position);
                        cols.into_iter().map(|c| (c.key, c.label)).collect()
                    })
                    .filter(|v: &Vec<(String, String)>| !v.is_empty())
                    .unwrap_or_else(|| {
                        let mut seen = std::collections::BTreeSet::new();
                        all_issues
                            .iter()
                            .filter(|i| seen.insert(i.status.clone()))
                            .map(|i| (i.status.clone(), i.status.clone()))
                            .collect()
                    });
                let lane_idx = self
                    .state
                    .companion_lane_idx
                    .min(lanes.len().saturating_sub(1));
                let mut lane_bar = div().flex().flex_wrap().gap(px(SPACE_4));
                for (idx, (key, label)) in lanes.iter().enumerate() {
                    let count = all_issues.iter().filter(|i| i.status == *key).count();
                    lane_bar = lane_bar.child(
                        tab_chip(
                            format!("comp-lane-{idx}"),
                            &format!("{label} ({count})"),
                            idx == lane_idx,
                            p,
                            scale,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.state.companion_lane_idx = idx;
                            cx.notify();
                        })),
                    );
                }
                insp = insp.child(lane_bar);
                let active_key = lanes.get(lane_idx).map(|(k, _)| k.as_str());
                let lane_issues: Vec<_> = all_issues
                    .into_iter()
                    .filter(|i| active_key.is_none_or(|k| i.status == k))
                    .collect();
                if lane_issues.is_empty() {
                    insp = insp.child(info_card("Lane", "No issues in this lane.", p, scale));
                } else {
                    let mut list = div()
                        .id("comp-board-scroll")
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .gap(px(SPACE_8));
                    for issue in lane_issues {
                        let iid = issue.issue_id;
                        let key_label = issue.key.to_string();
                        let status_label = issue.status.clone();
                        let title = issue.title.clone();
                        list = list.child(
                            div()
                                .id(SharedString::from(format!("comp-issue-{iid}")))
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .p(px(SPACE_8))
                                .rounded(px(6.0))
                                .bg(color(p.elevated))
                                .border_1()
                                .border_color(color(p.border))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.open_issue_and_subscribe(iid, true);
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                                .text_color(color(p.secondary))
                                                .child(key_label),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                                .text_color(color(p.secondary))
                                                .child(status_label),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                        .text_color(color(p.text))
                                        .child(title),
                                ),
                        );
                    }
                    insp = insp.child(list);
                }
            } else {
                let mut list = div()
                    .id("comp-list-scroll")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .gap(px(SPACE_8));
                for issue in all_issues {
                    let iid = issue.issue_id;
                    let key_label = issue.key.to_string();
                    let status_label = issue.status.clone();
                    let title = issue.title.clone();
                    list = list.child(
                        div()
                            .id(SharedString::from(format!("comp-issue-{iid}")))
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .p(px(SPACE_8))
                            .rounded(px(6.0))
                            .bg(color(p.elevated))
                            .border_1()
                            .border_color(color(p.border))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_issue_and_subscribe(iid, true);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                            .text_color(color(p.secondary))
                                            .child(key_label),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                            .text_color(color(p.secondary))
                                            .child(status_label),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                    .text_color(color(p.text))
                                    .child(title),
                            ),
                    );
                }
                insp = insp.child(list);
            }
        } else {
            insp = insp
                .child(heading("Inspector", p, scale))
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                        .text_color(color(p.secondary))
                        .child("Select an issue to inspect metadata, comments, wakeups, and live run logs here (⌥⌘B to toggle)."),
                )
                .child(info_card("Local Node", &self.state.node.pill_label(), p, scale));
        }

        insp
    }

    fn render_overlay(&self, p: ThemePalette, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let scale = self.state.text_scale;
        if self.state.show_quit_sheet {
            let run_label = match self.state.active_run_count {
                Some(n) => format!("{n} active run(s). Cancel is focused by default."),
                None => "Active run count is unknown. Cancel is focused by default.".to_owned(),
            };
            return Some(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(color(p.pressed))
                    .child(
                        div()
                            .w(px(420.0))
                            .p(px(SPACE_16))
                            .rounded(px(SHEET_RADIUS_PT))
                            .bg(color(p.elevated))
                            .border_1()
                            .border_color(color(p.border_strong))
                            .flex()
                            .flex_col()
                            .gap(px(SPACE_12))
                            .child(heading("Active runs on managed node", p, scale))
                            .child(
                                div()
                                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                    .text_color(color(p.text))
                                    .child(run_label),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(SPACE_8))
                                    .child(
                                        toolbar_button("quit-cancel", "Cancel", p, scale)
                                            .border_color(color(
                                                if self.state.quit_focus == QuitFocus::Cancel {
                                                    p.focus_ring
                                                } else {
                                                    p.border_strong
                                                },
                                            ))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.state.show_quit_sheet = false;
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        toolbar_button(
                                            "quit-detach",
                                            "Quit & keep running",
                                            p,
                                            scale,
                                        )
                                        .border_color(color(
                                            if self.state.quit_focus == QuitFocus::DetachKeepRunning
                                            {
                                                p.focus_ring
                                            } else {
                                                p.border_strong
                                            },
                                        ))
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                if let Some(b) = this.bridge.as_mut() {
                                                    b.detach_managed();
                                                }
                                                cx.quit();
                                            }),
                                        ),
                                    ),
                            ),
                    ),
            );
        }

        if self.state.show_command_palette {
            let matches = self.state.search_command_palette(&self.state.command_query);
            let mut list = div()
                .w(px(460.0))
                .p(px(SPACE_16))
                .rounded(px(SHEET_RADIUS_PT))
                .bg(color(p.elevated))
                .border_1()
                .border_color(color(p.border_strong))
                .flex()
                .flex_col()
                .gap(px(SPACE_8))
                .child(heading("Command Palette (⌘K)", p, scale))
                .child(
                    div()
                        .px(px(SPACE_12))
                        .py(px(SPACE_8))
                        .rounded(px(CONTROL_RADIUS_PT))
                        .bg(color(p.canvas))
                        .border_1()
                        .border_color(color(p.focus_ring))
                        .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                        .text_color(color(p.text))
                        .child(if self.state.command_query.is_empty() {
                            "Type to filter…".to_owned()
                        } else {
                            self.state.command_query.clone()
                        }),
                );

            for (idx, (title, sub, target)) in matches.into_iter().take(8).enumerate() {
                let focused = idx == self.state.command_focus;
                list = list.child(
                    div()
                        .id(SharedString::from(format!("cmd-item-{title}")))
                        .px(px(SPACE_12))
                        .py(px(SPACE_8))
                        .rounded(px(CONTROL_RADIUS_PT))
                        .bg(color(if focused { p.selection } else { p.panel }))
                        .border_1()
                        .border_color(color(if focused { p.focus_ring } else { p.panel }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.activate_palette_target(&target);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(format!("{title}  ·  {sub}")),
                        ),
                );
            }

            return Some(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(color(p.pressed))
                    .child(list),
            );
        }

        if self.state.show_help_overlay {
            return Some(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(color(p.pressed))
                    .child(
                        div()
                            .w(px(440.0))
                            .p(px(SPACE_16))
                            .rounded(px(SHEET_RADIUS_PT))
                            .bg(color(p.elevated))
                            .border_1()
                            .border_color(color(p.border_strong))
                            .flex()
                            .flex_col()
                            .gap(px(SPACE_8))
                            .child(heading("Keyboard Shortcuts (⌘/)", p, scale))
                            .child(info_card("⌘K", "Command / Quick Find", p, scale))
                            .child(info_card("⌘B", "Toggle Sidebar", p, scale))
                            .child(info_card("⌥⌘B", "Toggle Right Inspector", p, scale))
                            .child(info_card("v", "Toggle List / Board", p, scale))
                            .child(info_card("f", "Resume run log tail", p, scale))
                            .child(info_card("Esc", "Dismiss layer / Back", p, scale))
                            .child(
                                toolbar_button("close-help", "Close (Esc)", p, scale).on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.state.show_help_overlay = false;
                                        cx.notify();
                                    }),
                                ),
                            ),
                    ),
            );
        }

        None
    }
}

impl Render for SomaDesktopApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.drain_bridge_events();
        let viewport = window.viewport_size();
        self.state.window_width_pt = f32::from(viewport.width);

        let layout = self.state.layout();
        let p = self.palette();
        let show_sidebar = !self.state.sidebar_collapsed;
        let show_inspector = layout == PaneLayout::ThreePane
            && self.state.inspector_open
            && self.state.destination != Destination::BotView;

        let mut content = div().flex_1().w_full().min_h_0().flex().flex_row();
        if show_sidebar && layout != PaneLayout::OnePane {
            content = content.child(self.render_sidebar(p, cx));
        }
        content = content.child(self.render_main(p, layout, cx));
        if show_inspector {
            content = content.child(self.render_inspector(p, cx));
        }

        let mut root = div()
            .id("soma-desktop-root")
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(color(p.canvas))
            .text_color(color(p.text));
        if let Some(handle) = &self.focus_handle {
            root = root.track_focus(handle);
        }
        root = root
            .on_key_down(cx.listener(Self::handle_key_down))
            .child(self.render_toolbar(p, layout, cx))
            .child(content);

        // At 1-pane (<653 pt), show Sidebar as an overlay drawer when opened.
        if show_sidebar && layout == PaneLayout::OnePane {
            root = root.child(
                div()
                    .absolute()
                    .top(px(TOOLBAR_HEIGHT_PT))
                    .left_0()
                    .bottom_0()
                    .child(self.render_sidebar(p, cx)),
            );
        }

        if let Some(overlay) = self.render_overlay(p, cx) {
            root = root.child(overlay);
        }

        root
    }
}

fn heading(text: &str, p: ThemePalette, scale: f32) -> impl IntoElement {
    div()
        .text_size(px(scaled_pt(TYPE_HEADING_PT, scale)))
        .text_color(color(p.text))
        .child(text.to_owned())
}

fn section_label(text: &str, p: ThemePalette, scale: f32) -> impl IntoElement {
    div()
        .px(px(SPACE_8))
        .py(px(SPACE_4))
        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
        .text_color(color(p.secondary))
        .child(text.to_owned())
}

fn toolbar_button(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    p: ThemePalette,
    scale: f32,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id.into())
        .min_h(px(MIN_HIT_AREA_PT))
        .px(px(SPACE_8))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(p.elevated))
        .border_1()
        .border_color(color(p.border_strong))
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
        .text_color(color(p.text))
        .child(label.into())
}

fn tab_chip(
    id: impl Into<SharedString>,
    label: &str,
    active: bool,
    p: ThemePalette,
    scale: f32,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id.into())
        .min_h(px(MIN_HIT_AREA_PT))
        .px(px(SPACE_8))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(if active { p.selection } else { p.panel }))
        .border_1()
        .border_color(color(if active { p.accent } else { p.border }))
        .flex()
        .items_center()
        .cursor_pointer()
        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
        .text_color(color(if active { p.accent } else { p.text }))
        .child(label.to_owned())
}

fn sidebar_row(
    id: &str,
    label: &str,
    badge: Option<usize>,
    active: bool,
    p: ThemePalette,
    scale: f32,
) -> gpui::Stateful<gpui::Div> {
    let mut row = div()
        .id(SharedString::from(id.to_owned()))
        .min_h(px(ROW_HEIGHT_PT))
        .px(px(SPACE_8))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(if active { p.selection } else { p.panel }))
        .flex()
        .items_center()
        .justify_between()
        .cursor_pointer()
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(if active { p.accent } else { p.text }))
                .child(label.to_owned()),
        );
    if let Some(count) = badge {
        row = row.child(
            div()
                .px(px(SPACE_4))
                .rounded(px(CONTROL_RADIUS_PT))
                .bg(color(p.info_bg))
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.info))
                .child(count.to_string()),
        );
    }
    row
}

fn empty_state(title: &str, subtitle: &str, p: ThemePalette, scale: f32) -> impl IntoElement {
    div()
        .p(px(SPACE_16))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(p.panel))
        .border_1()
        .border_color(color(p.border))
        .flex()
        .flex_col()
        .gap(px(SPACE_4))
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(p.text))
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(subtitle.to_owned()),
        )
}

fn info_card(title: &str, detail: &str, p: ThemePalette, scale: f32) -> impl IntoElement {
    div()
        .p(px(SPACE_12))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(p.panel))
        .border_1()
        .border_color(color(p.border))
        .flex()
        .flex_col()
        .gap(px(SPACE_4))
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(p.text))
                .child(detail.to_owned()),
        )
}

/// Launches the GPUI window with periodic bridge event polling so incoming events trigger redraws.
pub fn run_window(state: DesktopState, bridge: Option<SomaBridge>) {
    gpui::Application::new().run(move |cx: &mut App| {
        let bounds = gpui::Bounds::centered(None, gpui::size(px(1440.0), px(900.0)), cx);
        let titlebar = gpui::TitlebarOptions {
            title: Some(SharedString::from("Soma")),
            appears_transparent: true,
            traffic_light_position: Some(gpui::point(px(16.0), px(16.0))),
        };
        let options = gpui::WindowOptions {
            window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
            titlebar: Some(titlebar),
            ..Default::default()
        };
        let _ = cx.open_window(options, |window, cx| {
            let handle = cx.focus_handle();
            handle.focus(window);
            let entity = cx.new(|_| {
                let mut app = SomaDesktopApp::new(state, bridge);
                app.focus_handle = Some(handle);
                app
            });
            let weak = entity.downgrade();
            cx.spawn(async move |cx| {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(100))
                        .await;
                    let Ok(keep_going) = weak.update(cx, |app, cx| {
                        if app.drain_bridge_events() {
                            cx.notify();
                        }
                        true
                    }) else {
                        break;
                    };
                    if !keep_going {
                        break;
                    }
                }
            })
            .detach();
            entity
        });
        cx.activate(true);
    });
}
