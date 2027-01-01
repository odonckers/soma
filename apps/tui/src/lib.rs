//! Keyboard-first Ratatui terminal client for Soma over `soma-client` / Synapse.

pub mod cli;
pub mod client;
pub mod input;
pub mod profiles_spaces;
pub mod render;
pub mod state;
pub mod terminal;
pub mod theme;

use client::{ApprovalSendOutcome, BackendCmd, BackendMsg, ChatSendOutcome};
use state::{App, ConnBadge, DeliveryState, ModalOverlay};

/// Applies a single [`BackendMsg`] into [`App`], returning any follow-up commands.
#[allow(clippy::too_many_lines)]
pub fn apply_backend_msg(app: &mut App, msg: BackendMsg) -> Vec<BackendCmd> {
    match msg {
        BackendMsg::Connected {
            host_name,
            host_id,
            principal,
            role,
            capabilities,
        } => {
            app.conn = ConnBadge::Connected {
                host_name,
                host_id,
                principal,
                role,
            };
            app.negotiated_capabilities = capabilities;
            app.pending_refresh_epoch = Some(app.reset_epoch);
            app.status_banner = None;
        }
        BackendMsg::Reconnecting {
            attempt,
            last_error,
        } => {
            app.conn = ConnBadge::Reconnecting {
                attempt,
                last_error: last_error.clone(),
            };
            app.set_banner(
                format!("Reconnecting (attempt {attempt}): {last_error}"),
                false,
            );
        }
        BackendMsg::Denied { reason } => {
            app.conn = ConnBadge::Denied {
                reason: reason.clone(),
            };
            app.set_banner(format!("Denied: {reason}"), true);
        }
        BackendMsg::Offline { reason } => {
            app.conn = ConnBadge::Offline {
                reason: reason.clone(),
            };
            app.set_banner(format!("Offline: {reason}"), true);
        }
        BackendMsg::StateReset { reason } => {
            app.purge_cached_content(&reason);
        }
        BackendMsg::Snapshot(snap) => {
            // Reject late untagged workspace snapshots arriving after revocation
            // when no refresh is authorized for the current reset epoch.
            if matches!(snap, synapse::somad::SomadSnapshot::Workspace { .. })
                && app.pending_refresh_epoch != Some(app.reset_epoch)
            {
                return Vec::new();
            }
            app.apply_snapshot(snap);
        }
        BackendMsg::WorkspaceListed {
            epoch,
            workspace,
            projects,
        } => {
            if epoch == app.reset_epoch {
                app.apply_snapshot(synapse::somad::SomadSnapshot::Workspace {
                    workspace,
                    projects,
                });
            }
        }
        BackendMsg::SessionsListed { epoch, sessions } => {
            // Discard stale session list replies from a prior reset epoch (even after a second R).
            if epoch == app.reset_epoch {
                app.upsert_sessions(sessions);
            }
        }
        BackendMsg::ProjectChatsResolved { epoch, chats } => {
            if epoch == app.reset_epoch {
                let prev_tid = (app.main_view == state::MainView::ProjectChat)
                    .then(|| app.active_session().map(|s| s.thread_id))
                    .flatten();
                for (_, (binding, session)) in chats {
                    app.upsert_project_chat(binding, session);
                }
                if app.main_view == state::MainView::ProjectChat {
                    let new_tid = app.active_session().map(|s| s.thread_id);
                    if new_tid != prev_tid
                        && let Some(thread_id) = new_tid
                    {
                        return vec![BackendCmd::SelectThread { thread_id }];
                    }
                }
            }
        }
        BackendMsg::Event { sequence, event } => {
            app.apply_event(sequence, event);
        }
        BackendMsg::TurnDelta(delta) => {
            app.apply_turn_delta(&delta);
        }
        BackendMsg::Resync { reason, high_water } => {
            app.apply_resync(reason, high_water);
            if reason == synapse::replay::ResyncReason::VisibilityRevoked
                && app.has_profiles_spaces()
            {
                let fence_epoch = app.ps.fence.client_fence_epoch;
                let mut cmds = vec![BackendCmd::ResubscribeCatalog {
                    profile_id: app.ps.active_profile_id,
                    space_id: app.ps.active_space_id,
                    fence_epoch,
                }];
                let threads: Vec<_> = app.ps.fence.quarantined_threads.iter().copied().collect();
                for thread_id in threads {
                    cmds.push(BackendCmd::RevalidateThread {
                        thread_id,
                        fence_epoch,
                    });
                }
                return cmds;
            }
        }
        BackendMsg::TransitionPreview(preview) => {
            if let Some(ModalOverlay::Move(m)) = &mut app.modal
                && m.issue_id == preview.issue_id
                && m.targets
                    .get(m.cursor)
                    .is_some_and(|col| col.key == preview.to_status)
            {
                m.preview = Some(preview);
                m.loading_preview = false;
            }
        }
        BackendMsg::TransitionDone {
            command_id,
            result: Ok(issue),
        } => {
            // Exact CommandId match prevents stale transitions from consuming newer receipts.
            if app.pending_transitions.remove(&command_id) {
                let key = issue.key.as_str().to_owned();
                let status = issue.status.clone();
                app.issues.insert(issue.issue_id, issue);
                app.restore_issue_cursor_from_selected();
                app.set_banner(format!("Moved {key} -> {status}"), false);
            }
        }
        BackendMsg::TransitionDone {
            command_id,
            result: Err(err),
        } => {
            if app.pending_transitions.remove(&command_id) {
                app.set_banner(format!("Move failed: {err}"), true);
            }
        }
        BackendMsg::CreateIssueDone {
            command_id,
            result: Ok(issue),
        } => {
            // Track by exact CommandId so concurrent creates never collide and
            // stale replies after StateReset/VisibilityRevoked are discarded (#4).
            let Some((pid, submitted_title, submitted_desc, submitted_prio)) =
                app.pending_creates.remove(&command_id)
            else {
                return Vec::new();
            };
            app.create_issue_cmd_ids.remove(&(
                pid,
                submitted_title.clone(),
                submitted_desc.clone(),
                App::priority_key(submitted_prio),
            ));
            // Only clear the saved form if it still matches what was submitted.
            if app.create_issue_drafts.get(&pid).is_some_and(|draft| {
                draft.title.trim() == submitted_title
                    && draft.description == submitted_desc
                    && draft.priority == submitted_prio
            }) {
                app.create_issue_drafts.remove(&pid);
            }
            let key = issue.key.as_str().to_owned();
            app.selected_issue_id = Some(issue.issue_id);
            app.issues.insert(issue.issue_id, issue);
            app.restore_issue_cursor_from_selected();
            app.set_banner(format!("Created {key}"), false);
        }
        BackendMsg::CreateIssueDone {
            command_id,
            result: Err(err),
        } => {
            // Remove only THIS failed CommandId; keep other queued creates intact (#4).
            if app.pending_creates.remove(&command_id).is_some() {
                app.set_banner(format!("Create failed (form preserved): {err}"), true);
            }
        }
        BackendMsg::CommentDone {
            command_id,
            result: Ok(comment),
        } => {
            // Discard stale responses from before a StateReset / VisibilityRevoked (#2).
            let Some((iid, parent_id, sent_text)) = app.pending_comments.remove(&command_id) else {
                return Vec::new();
            };
            app.comment_cmd_ids
                .remove(&(iid, parent_id, sent_text.clone()));
            if app
                .comment_drafts
                .get(&(iid, parent_id))
                .is_some_and(|d| d == &sent_text)
            {
                app.comment_drafts.remove(&(iid, parent_id));
            }
            let list = app.comments_by_issue.entry(comment.issue_id).or_default();
            if !list.iter().any(|c| c.comment_id == comment.comment_id) {
                list.push(comment);
            }
            app.set_banner("Comment posted", false);
        }
        BackendMsg::CommentDone {
            command_id,
            result: Err(err),
        } => {
            // Keep `comment_drafts` AND `comment_cmd_ids` intact so retry reuses the same
            // CommandId for server-side deduplication (#4). Ignore if cleared by reset (#2).
            if app.pending_comments.remove(&command_id).is_some() {
                app.set_banner(format!("Comment failed (draft preserved): {err}"), true);
            }
        }
        BackendMsg::HandoffDone {
            command_id,
            result: Ok(handoff),
        } => {
            // Exact CommandId match prevents stale handoffs from consuming newer receipts.
            if app.pending_handoffs.remove(&command_id) {
                app.handoffs.insert(handoff.handoff_id, handoff);
                app.set_banner("Peer handoff updated", false);
            }
        }
        BackendMsg::HandoffDone {
            command_id,
            result: Err(err),
        } => {
            if app.pending_handoffs.remove(&command_id) {
                app.set_banner(format!("Handoff failed: {err}"), true);
            }
        }
        BackendMsg::InboxMutationDone {
            command_id,
            result: Ok(item),
        } => {
            app.pending_archive_ids.remove(&command_id);
            // Discard stale inbox completions arriving after StateReset / VisibilityRevoked (#1).
            if app.pending_inbox.remove(&command_id) {
                app.inbox.insert(item.issue_id, item);
            }
        }
        BackendMsg::InboxMutationDone {
            command_id,
            result: Err(err),
        } => {
            app.pending_archive_ids.remove(&command_id);
            if app.pending_inbox.remove(&command_id) {
                app.set_banner(format!("Inbox update failed: {err}"), true);
            }
        }
        BackendMsg::ChatResult {
            key,
            command_id,
            text,
            result,
        } => {
            // Discard stale chat completions arriving after StateReset / VisibilityRevoked.
            if !app.pending_chats.contains(&command_id) {
                return Vec::new();
            }
            if !matches!(result, ChatSendOutcome::Unknown(_)) {
                app.pending_chats.remove(&command_id);
            }
            match result {
                ChatSendOutcome::Accepted { turn_id, sequence } => {
                    // Clear draft only if unchanged since send.
                    if app.drafts.get(&key).is_some_and(|d| d == &text) {
                        app.drafts.remove(&key);
                    }
                    app.deliveries
                        .insert(key, DeliveryState::Delivered { turn_id, sequence });
                    app.set_banner("Message delivered", false);
                }
                ChatSendOutcome::Rejected(message) => {
                    app.deliveries.insert(
                        key,
                        DeliveryState::Rejected {
                            message: message.clone(),
                        },
                    );
                    app.set_banner(format!("Send rejected (draft preserved): {message}"), true);
                }
                ChatSendOutcome::Unknown(message) => {
                    let sent_after_seq = match app.deliveries.get(&key) {
                        Some(DeliveryState::Sending { sent_after_seq, .. }) => *sent_after_seq,
                        _ => app
                            .sessions
                            .iter()
                            .find(|s| s.thread_id == key.thread_id)
                            .map_or(synapse::ids::Sequence(0), |s| s.latest_sequence),
                    };
                    app.deliveries.insert(
                        key,
                        DeliveryState::Unknown {
                            command_id,
                            text,
                            sent_after_seq,
                            message: message.clone(),
                        },
                    );
                    app.set_banner(
                        format!("Unknown delivery (draft preserved): {message}"),
                        true,
                    );
                }
            }
        }
        BackendMsg::ApprovalResult {
            approval_id,
            outcome,
        } => {
            // Discard stale approval results after reset/revocation.
            if !app.approval_locks.contains_key(&approval_id) {
                return Vec::new();
            }
            match outcome {
                ApprovalSendOutcome::Decided(record) => {
                    app.approvals.insert(approval_id, record);
                    app.approval_locks.remove(&approval_id);
                    app.set_banner("Approval decision recorded", false);
                }
                ApprovalSendOutcome::Rejected(msg) => {
                    // Keep lock active until the authoritative refresh returns (#4).
                    if let Some(lock) = app.approval_locks.get_mut(&approval_id) {
                        lock.in_flight = false;
                        lock.unknown_outcome = true;
                        lock.message = Some(format!("rejected; refreshing: {msg}"));
                    }
                    app.set_banner(format!("Approval rejected: {msg}"), true);
                    return vec![BackendCmd::RefreshApproval { approval_id }];
                }
                ApprovalSendOutcome::Unknown(msg) => {
                    if let Some(lock) = app.approval_locks.get_mut(&approval_id) {
                        lock.in_flight = false;
                        lock.unknown_outcome = true;
                        lock.message = Some(msg.clone());
                    }
                    app.set_banner(msg, true);
                    return vec![BackendCmd::RefreshApproval { approval_id }];
                }
            }
        }
        BackendMsg::ApprovalRefreshed {
            approval_id,
            result: Ok(record),
        } => {
            // Discard stale refreshes after reset/revocation cleared the queue.
            if !app.approvals.contains_key(&approval_id)
                && !app.approval_locks.contains_key(&approval_id)
            {
                return Vec::new();
            }
            let decided = record.state != synapse::somad::ApprovalState::Pending;
            app.approvals.insert(approval_id, record);
            // Reconcile lock against the authoritative refresh: clear if decided OR
            // if no request is still in-flight (#4).
            let should_clear = decided
                || app
                    .approval_locks
                    .get(&approval_id)
                    .is_some_and(|l| !l.in_flight);
            if should_clear {
                app.approval_locks.remove(&approval_id);
            }
            app.reconcile_open_approval_review();
        }
        BackendMsg::ApprovalRefreshed {
            result: Err(err), ..
        } => {
            app.set_banner(format!("Refresh approval failed: {err}"), true);
        }
        BackendMsg::DocsLoaded {
            epoch,
            workspace_id,
            mounts,
            docs,
            unavailable,
        } => {
            if epoch == app.reset_epoch && workspace_id == app.active_workspace_id {
                app.doc_mounts = mounts;
                app.docs = docs;
                app.docs_unavailable = unavailable;
            }
        }
        BackendMsg::ProfilesLoaded {
            profiles,
            all_spaces,
        } => {
            if app.ps.active_profile_id.is_none() {
                app.ps.active_profile_id = profiles.first().map(|p| p.profile_id);
            }
            app.ps.profiles = profiles;
            app.ps.all_spaces = all_spaces;
        }
        BackendMsg::BotViewLoaded {
            fence_epoch,
            inspector,
            assigned_tasks,
            config,
        } => {
            if !app.ps.fence.accepts(fence_epoch)
                || app.main_view != crate::state::MainView::BotView
            {
                return Vec::new();
            }
            let Some(open_bot) = app.ps.open_bot else {
                return Vec::new();
            };
            let mut cmds = Vec::new();
            if let Some(snap) = inspector {
                let target_matches = (snap.target_host_id, snap.bot_id) == open_bot;
                let profile_matches = app
                    .ps
                    .active_profile_id
                    .is_none_or(|pid| pid == snap.profile_id);
                if target_matches && profile_matches {
                    let binding = snap
                        .direct_chat_allowed
                        .then(|| snap.main_thread_binding.clone())
                        .flatten();
                    if app.ps.bot_inspector.apply_snapshot(snap)
                        && let Some(binding) = binding
                    {
                        app.active_thread_id = Some(binding.thread_id);
                        cmds.push(BackendCmd::SelectThread {
                            thread_id: binding.thread_id,
                        });
                    }
                }
            }
            if let Some(tasks) = assigned_tasks {
                app.ps.bot_assigned_tasks = Some(tasks);
            }
            if let Some(cfg) = config {
                app.ps.bot_config = Some(cfg);
            }
            return cmds;
        }
        BackendMsg::NodePanelLoaded { fence_epoch, panel } => {
            if !app.ps.fence.accepts(fence_epoch) {
                return Vec::new();
            }
            app.ps.node_panel = Some(panel);
        }
        BackendMsg::CatalogResnapshot {
            fence_epoch,
            snapshot,
        } => {
            if let synapse::somad::SomadSnapshot::Catalog {
                profile_id,
                hosts,
                bots,
                ..
            } = &snapshot
            {
                if let (Some(active_pid), Some(snap_pid)) = (app.ps.active_profile_id, *profile_id)
                    && active_pid != snap_pid
                {
                    return Vec::new();
                }
                let visible_bots: Vec<_> = bots.iter().map(|b| (b.host_id, b.bot_id)).collect();
                if app
                    .ps
                    .fence
                    .accept_resnapshot(fence_epoch, hosts, &visible_bots)
                {
                    app.apply_snapshot(snapshot);
                    let (revoked_bots, revoked_threads) = app.ps.fence.take_confirmed_revoked();
                    for (hid, bid) in revoked_bots {
                        app.ps.catalog.bots.remove(&(hid, bid));
                    }
                    app.drafts
                        .retain(|k, _| !revoked_threads.contains(&k.thread_id));
                    // Schedule exact revalidation for any bot absent from the resnapshot.
                    let pending_bots: Vec<_> =
                        app.ps.fence.quarantined_targets.iter().copied().collect();
                    if !pending_bots.is_empty() {
                        let profile_id = app.ps.active_profile_id;
                        return pending_bots
                            .into_iter()
                            .map(|(host_id, bot_id)| BackendCmd::RevalidateBot {
                                profile_id,
                                host_id,
                                bot_id,
                                fence_epoch,
                            })
                            .collect();
                    }
                }
            }
        }
        BackendMsg::ThreadRevalidated {
            fence_epoch,
            thread_id,
            authorized,
        } => {
            if let Some(still_authorized) = authorized
                && app
                    .ps
                    .fence
                    .record_thread_revalidation(fence_epoch, thread_id, still_authorized)
            {
                let (_revoked_bots, revoked_threads) = app.ps.fence.take_confirmed_revoked();
                if !revoked_threads.is_empty() {
                    app.drafts
                        .retain(|k, _| !revoked_threads.contains(&k.thread_id));
                    app.deliveries
                        .retain(|k, _| !revoked_threads.contains(&k.thread_id));
                    app.sessions
                        .retain(|s| !revoked_threads.contains(&s.thread_id));
                    app.project_chats
                        .retain(|_, (_, s)| !revoked_threads.contains(&s.thread_id));
                    app.project_threads
                        .retain(|_, tid| !revoked_threads.contains(tid));
                    for tid in &revoked_threads {
                        app.turns_by_thread.remove(tid);
                        app.streaming_by_thread.remove(tid);
                        if app.active_thread_id == Some(*tid) {
                            app.active_thread_id = None;
                        }
                    }
                }
            }
        }
        BackendMsg::BotRevalidated {
            fence_epoch,
            host_id,
            bot_id,
            authorized,
        } => {
            if let Some(still_authorized) = authorized
                && app.ps.fence.record_bot_revalidation(
                    fence_epoch,
                    host_id,
                    bot_id,
                    still_authorized,
                )
            {
                let (revoked_bots, _revoked_threads) = app.ps.fence.take_confirmed_revoked();
                for (hid, bid) in revoked_bots {
                    app.ps.catalog.bots.remove(&(hid, bid));
                }
            }
        }
        BackendMsg::Error(err) => {
            app.set_banner(err, true);
        }
    }
    Vec::new()
}
