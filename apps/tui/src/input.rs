//! Keyboard and paste input handling with strict precedence (§5.1):
//! Modal > Compose / Editor > Filter > Focused Pane > Global.

use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use synapse::somad::{
    ApprovalDecision, ApprovalState, HandoffDirection, InboxMutation, IssuePriority,
};

use crate::client::{BackendCmd, fresh_cmd_id};
use crate::state::{
    App, ApprovalFocus, ApprovalLock, ConfirmFocus, CreateIssueModal, DeliveryState, FocusPane,
    HandoffModal, InboxTab, InboxUndo, InspectorView, IssuesLayout, MainView, ModalOverlay,
    NavItem, PaletteAction, TransitionModal, ViewsFilter,
};

/// Handles a single terminal key event, returning any backend commands to dispatch.
pub fn handle_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    let prev_target = displayed_chat_thread(app);
    let mut cmds = handle_key_inner(app, key);
    let next_target = displayed_chat_thread(app);
    if next_target != prev_target
        && let Some(tid) = next_target
        && !cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::SelectThread { thread_id } if *thread_id == tid))
    {
        cmds.push(BackendCmd::SelectThread { thread_id: tid });
    }
    cmds
}

fn displayed_chat_thread(app: &App) -> Option<synapse::ids::ThreadId> {
    if matches!(app.main_view, MainView::Chat | MainView::ProjectChat) {
        app.active_session().map(|s| s.thread_id)
    } else {
        None
    }
}

#[allow(clippy::too_many_lines)]
fn handle_key_inner(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    // Ctrl-C exits cleanly, flushing any deferred inbox archive so it is never silently dropped.
    if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C'))
    {
        app.running = false;
        return app.force_flush_pending_archive().into_iter().collect();
    }

    // 1. Modal overlay has highest precedence.
    if app.modal.is_some() {
        return handle_modal_key(app, key);
    }

    // 2. Active composer (multi-line editor: Return=newline, Ctrl-G=send, Esc=exit).
    if app.compose_active {
        return handle_compose_key(app, key);
    }

    // 3. Active filter input.
    if app.filter_active {
        return handle_filter_key(app, key);
    }

    // 4. Approval review screen (strictly neutral & repeat-safe).
    if app.approval_review.is_some() {
        return handle_approval_review_key(app, key);
    }

    // Ignore release events in browse mode.
    if key.kind == KeyEventKind::Release {
        return Vec::new();
    }

    // Global keys valid in browse mode.
    match key.code {
        KeyCode::Char('q') => {
            app.running = false;
            return app.force_flush_pending_archive().into_iter().collect();
        }
        KeyCode::Char(':') => {
            app.modal = Some(ModalOverlay::Palette {
                query: String::new(),
                cursor: 0,
                invoking_focus: app.focus,
            });
            return Vec::new();
        }
        KeyCode::Char('?') => {
            app.modal = Some(ModalOverlay::Help);
            return Vec::new();
        }
        KeyCode::Char('g') => {
            app.modal = Some(ModalOverlay::GoChord);
            return Vec::new();
        }
        KeyCode::Char('i') => {
            app.inspector_open = !app.inspector_open;
            if !app.inspector_open && app.focus == FocusPane::Inspector {
                app.focus = FocusPane::Main;
            }
            return Vec::new();
        }
        KeyCode::Tab => {
            app.focus = match app.focus {
                FocusPane::Sidebar => FocusPane::Main,
                FocusPane::Main => {
                    if app.inspector_open {
                        FocusPane::Inspector
                    } else {
                        FocusPane::Sidebar
                    }
                }
                FocusPane::Inspector => FocusPane::Sidebar,
            };
            return Vec::new();
        }
        KeyCode::BackTab => {
            app.focus = match app.focus {
                FocusPane::Sidebar => {
                    if app.inspector_open {
                        FocusPane::Inspector
                    } else {
                        FocusPane::Main
                    }
                }
                FocusPane::Main => FocusPane::Sidebar,
                FocusPane::Inspector => FocusPane::Main,
            };
            return Vec::new();
        }
        KeyCode::Esc => {
            return handle_browse_esc(app);
        }
        KeyCode::Char('/') => {
            app.filter_active = true;
            return Vec::new();
        }
        KeyCode::Char('c') => {
            if let Some(proj) = app.active_project().cloned() {
                let form = app
                    .create_issue_drafts
                    .get(&proj.project_id)
                    .cloned()
                    .unwrap_or(CreateIssueModal {
                        project_id: proj.project_id,
                        title: String::new(),
                        description: String::new(),
                        priority: IssuePriority::Medium,
                        parent_id: None,
                        stage: None,
                        active_field: 0,
                        error: None,
                    });
                app.modal = Some(ModalOverlay::CreateIssue(form));
            } else {
                app.set_banner("No active project for issue creation", true);
            }
            return Vec::new();
        }
        KeyCode::Char('R') => {
            let epoch = app.reset_epoch;
            app.pending_refresh_epoch = Some(epoch);
            return vec![BackendCmd::RefreshAll { epoch }];
        }
        _ => {}
    }

    // Pane-scoped navigation and actions.
    match app.focus {
        FocusPane::Sidebar => handle_sidebar_key(app, key),
        FocusPane::Inspector => handle_inspector_key(app, key),
        FocusPane::Main => handle_main_key(app, key),
    }
}

/// Inserts bracketed paste text inertly without triggering shortcuts or Send (§5.3).
pub fn handle_paste(app: &mut App, text: &str) {
    let cleaned = text.replace("\r\n", "\n").replace('\r', "\n");
    if let Some(modal) = &mut app.modal {
        match modal {
            ModalOverlay::Palette { query, cursor, .. } => {
                query.push_str(&cleaned.replace('\n', " "));
                *cursor = 0;
            }
            ModalOverlay::CommentCompose {
                issue_id,
                parent_comment_id,
                text: buf,
                ..
            } => {
                buf.push_str(&cleaned);
                app.comment_drafts
                    .insert((*issue_id, *parent_comment_id), buf.clone());
            }
            ModalOverlay::CreateIssue(m) => {
                if m.active_field == 0 {
                    m.title.push_str(&cleaned.replace('\n', " "));
                } else if m.active_field == 1 {
                    m.description.push_str(&cleaned);
                }
            }
            ModalOverlay::CreateHandoff(m) => {
                if m.active_field == 0 {
                    m.to_address.push_str(&cleaned.replace('\n', " "));
                }
            }
            ModalOverlay::Help | ModalOverlay::Move(_) | ModalOverlay::GoChord => {}
        }
        return;
    }
    if app.compose_active {
        app.insert_draft_text(&cleaned);
        return;
    }
    if app.filter_active {
        app.filter_query.push_str(&cleaned.replace('\n', " "));
    }
}

fn handle_browse_esc(app: &mut App) -> Vec<BackendCmd> {
    if !app.filter_query.is_empty() {
        app.filter_query.clear();
        return Vec::new();
    }
    if app.pop_nav_snapshot() {
        return Vec::new();
    }
    if matches!(
        app.inspector,
        InspectorView::IssueDetail { .. } | InspectorView::RunLog { .. }
    ) {
        app.inspector = InspectorView::IssuesCompanion;
        return Vec::new();
    }
    Vec::new()
}

#[allow(clippy::too_many_lines)]
fn handle_sidebar_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    if !app.ps.catalog.hosts.is_empty() || !app.ps.profiles.is_empty() {
        use crate::profiles_spaces::SidebarRow;
        let ws_label = app
            .active_workspace()
            .map_or("default", |ws| ws.slug.as_str());
        let rows = app.ps.build_sidebar_rows(ws_label);
        if rows.is_empty() {
            return Vec::new();
        }
        if app.sidebar_cursor >= rows.len() {
            app.sidebar_cursor = rows.len() - 1;
        }
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                app.sidebar_cursor = app.sidebar_cursor.saturating_sub(1);
                app.ps.focused_row_id = Some(rows[app.sidebar_cursor].id());
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if app.sidebar_cursor + 1 < rows.len() {
                    app.sidebar_cursor += 1;
                    app.ps.focused_row_id = Some(rows[app.sidebar_cursor].id());
                }
            }
            KeyCode::Left | KeyCode::Char('h') => {
                if let SidebarRow::TeamFolder {
                    host_id, squad_id, ..
                } = &rows[app.sidebar_cursor]
                {
                    app.ps.collapsed_folders.insert((*host_id, *squad_id));
                }
            }
            KeyCode::Right | KeyCode::Char('l') => {
                if let SidebarRow::TeamFolder {
                    host_id, squad_id, ..
                } = &rows[app.sidebar_cursor]
                {
                    app.ps.collapsed_folders.remove(&(*host_id, *squad_id));
                }
            }
            KeyCode::Enter => match &rows[app.sidebar_cursor] {
                SidebarRow::TeamFolder {
                    host_id, squad_id, ..
                } => {
                    // Folder activation strictly folds/expands; never navigates away.
                    app.ps.toggle_folder(*host_id, *squad_id);
                }
                SidebarRow::Bot { entry, .. } => {
                    app.ps.open_bot_fresh(entry.host_id, entry.bot_id);
                    app.main_view = MainView::BotView;
                    app.focus = FocusPane::Main;
                    if let Some(profile_id) = app.ps.active_profile_id {
                        return vec![BackendCmd::OpenBotView {
                            profile_id,
                            host_id: entry.host_id,
                            bot_id: entry.bot_id,
                            selection_generation: app.ps.bot_inspector.active_selection_generation,
                            direct_chat_allowed: entry.direct_chat_allowed,
                            fence_epoch: app.ps.fence.client_fence_epoch,
                        }];
                    }
                }
                SidebarRow::Favorite { entry, .. } => {
                    let mode = app.ps.open_bot_fresh(entry.target_host_id, entry.bot_id);
                    app.main_view = MainView::BotView;
                    app.focus = FocusPane::Main;
                    if let Some(profile_id) = app.ps.active_profile_id {
                        return vec![BackendCmd::OpenBotView {
                            profile_id,
                            host_id: entry.target_host_id,
                            bot_id: entry.bot_id,
                            selection_generation: app.ps.bot_inspector.active_selection_generation,
                            direct_chat_allowed: mode.is_some_and(
                                crate::profiles_spaces::BotViewMode::allows_direct_chat,
                            ),
                            fence_epoch: app.ps.fence.client_fence_epoch,
                        }];
                    }
                }
                SidebarRow::NodeHeader { host, .. } => {
                    app.ps.open_node_panel_host = Some(host.host_id);
                    app.main_view = MainView::NodePanel;
                    app.focus = FocusPane::Main;
                    if let Some(profile_id) = app.ps.active_profile_id {
                        return vec![BackendCmd::LoadNodePanel {
                            profile_id,
                            host_id: host.host_id,
                            fence_epoch: app.ps.fence.client_fence_epoch,
                        }];
                    }
                }
                SidebarRow::SpaceHeading { .. } => {
                    let grouped = app.ps.spaces_grouped_by_profile();
                    let all_spaces: Vec<_> = grouped
                        .into_iter()
                        .flat_map(|(pid, list)| list.into_iter().map(move |s| (pid, s.space_id)))
                        .collect();
                    if let Some(pos) = all_spaces
                        .iter()
                        .position(|(_, sid)| Some(*sid) == app.ps.active_space_id)
                    {
                        let (next_profile, next_space) = all_spaces[(pos + 1) % all_spaces.len()];
                        let profile_changed = app.ps.active_profile_id != Some(next_profile);
                        if profile_changed {
                            app.ps.switch_profile(next_profile);
                        }
                        app.ps.switch_space(next_space);
                        if profile_changed {
                            return vec![BackendCmd::ResubscribeCatalog {
                                profile_id: Some(next_profile),
                                space_id: Some(next_space),
                                fence_epoch: app.ps.fence.client_fence_epoch,
                            }];
                        }
                    }
                }
            },
            _ => {}
        }
        return Vec::new();
    }
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => {
            app.sidebar_cursor = app.sidebar_cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if app.sidebar_cursor + 1 < NavItem::ALL.len() {
                app.sidebar_cursor += 1;
            }
        }
        KeyCode::Enter => {
            let item = NavItem::ALL[app.sidebar_cursor];
            return activate_nav_item(app, item);
        }
        _ => {}
    }
    Vec::new()
}

fn activate_nav_item(app: &mut App, item: NavItem) -> Vec<BackendCmd> {
    app.focus = FocusPane::Main;
    if app.main_view == MainView::BotView || app.ps.open_bot.is_some() {
        app.ps.open_bot = None;
        let _ = app.ps.bot_inspector.advance_selection_generation();
    }
    match item {
        NavItem::Inbox => {
            app.main_view = MainView::Inbox;
        }
        NavItem::Approvals => {
            app.main_view = MainView::Approvals;
        }
        NavItem::Chat => {
            app.main_view = MainView::Chat;
            if let Some(session) = app.active_session() {
                return vec![BackendCmd::SelectThread {
                    thread_id: session.thread_id,
                }];
            }
        }
        NavItem::Docs => {
            app.main_view = MainView::Docs;
            return vec![BackendCmd::LoadDocs {
                epoch: app.reset_epoch,
                workspace_id: app.active_workspace_id,
            }];
        }
        NavItem::Views => {
            app.main_view = MainView::Views;
        }
        NavItem::PinnedProjects => {
            app.main_view = MainView::ProjectChat;
            app.inspector = InspectorView::IssuesCompanion;
            app.inspector_open = true;
            if let Some(pid) = app.active_project_id {
                let mut cmds = vec![BackendCmd::SelectProject { project_id: pid }];
                if let Some(session) = app.active_session() {
                    cmds.push(BackendCmd::SelectThread {
                        thread_id: session.thread_id,
                    });
                }
                return cmds;
            }
        }
        NavItem::AllProjects => {
            app.main_view = MainView::Projects;
        }
        NavItem::AgentsSquads => {
            app.main_view = MainView::AgentsSquads;
        }
        NavItem::Autopilot => {
            app.main_view = MainView::Autopilot;
        }
        NavItem::Settings => {
            app.main_view = MainView::Settings;
        }
    }
    Vec::new()
}

fn handle_main_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    match app.main_view {
        MainView::Inbox => handle_inbox_key(app, key),
        MainView::Approvals => handle_approvals_list_key(app, key),
        MainView::ProjectChat | MainView::Chat => handle_chat_key(app, key),
        MainView::FocusedIssues | MainView::Views => handle_issues_key(app, key, false),
        MainView::Projects => handle_projects_key(app, key),
        MainView::Docs => handle_docs_key(app, key),
        MainView::AgentsSquads => {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    app.agents_cursor = app.agents_cursor.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j')
                    if app.agents_cursor + 1 < app.bots.len() + app.squads.len() =>
                {
                    app.agents_cursor += 1;
                }
                _ => {}
            }
            Vec::new()
        }
        MainView::Autopilot => {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    app.autopilot_cursor = app.autopilot_cursor.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j')
                    if app.autopilot_cursor + 1 < app.autopilots.len() =>
                {
                    app.autopilot_cursor += 1;
                }
                _ => {}
            }
            Vec::new()
        }
        MainView::BotView => {
            if matches!(key.code, KeyCode::Char('e'))
                && app
                    .ps
                    .active_bot_view_mode()
                    .is_some_and(crate::profiles_spaces::BotViewMode::allows_direct_chat)
            {
                if app.is_active_draft_quarantined() {
                    app.set_banner("Sends suspended while verifying access", true);
                } else if app.ps.verified_open_bot_binding().is_none() {
                    app.set_banner("Waiting for verified bot thread binding", true);
                } else {
                    app.compose_active = true;
                }
            }
            Vec::new()
        }
        MainView::Settings | MainView::NodePanel => Vec::new(),
    }
}

fn handle_inspector_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    match app.inspector.clone() {
        InspectorView::IssuesCompanion => handle_issues_key(app, key, true),
        InspectorView::OverviewCompanion => {
            if key.code == KeyCode::Char('v') {
                app.inspector = InspectorView::IssuesCompanion;
            }
            Vec::new()
        }
        InspectorView::IssueDetail { issue_id, .. } => handle_issue_detail_key(app, key, issue_id),
        InspectorView::RunLog { run_id, .. } => handle_run_log_key(app, key, run_id),
        InspectorView::ApprovalReview { .. } => handle_approval_review_key(app, key),
    }
}

#[allow(clippy::too_many_lines)]
fn handle_inbox_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    let items: Vec<_> = app.filtered_inbox_items().into_iter().cloned().collect();
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => {
            app.inbox_cursor = app.inbox_cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if app.inbox_cursor + 1 < items.len() {
                app.inbox_cursor += 1;
            }
        }
        KeyCode::Left | KeyCode::Char('h')
            if key.modifiers.is_empty() && key.code == KeyCode::Left =>
        {
            let idx = InboxTab::ALL
                .iter()
                .position(|t| *t == app.inbox_tab)
                .unwrap_or(0);
            app.inbox_tab = InboxTab::ALL[idx.saturating_sub(1)];
            app.inbox_cursor = 0;
        }
        KeyCode::Right => {
            let idx = InboxTab::ALL
                .iter()
                .position(|t| *t == app.inbox_tab)
                .unwrap_or(0);
            app.inbox_tab = InboxTab::ALL[(idx + 1).min(InboxTab::ALL.len() - 1)];
            app.inbox_cursor = 0;
        }
        KeyCode::Enter => {
            if let Some(item) = items.get(app.inbox_cursor) {
                app.push_nav_snapshot();
                app.inspector = InspectorView::IssueDetail {
                    issue_id: item.issue_id,
                    from_companion: false,
                };
                app.inspector_open = true;
                app.focus = FocusPane::Inspector;
                app.record_recency(item.issue_id.to_string());
                return vec![BackendCmd::SelectIssue {
                    issue_id: item.issue_id,
                }];
            }
        }
        KeyCode::Char('u') => {
            if let Some(item) = items.get(app.inbox_cursor) {
                let mutation = if item.unread {
                    InboxMutation::MarkRead {
                        issue_id: item.issue_id,
                        through_sequence: item.latest_sequence,
                    }
                } else {
                    InboxMutation::MarkUnread {
                        issue_id: item.issue_id,
                    }
                };
                let cmd_id = fresh_cmd_id();
                app.pending_inbox.insert(cmd_id);
                return vec![BackendCmd::ApplyInboxMutation {
                    command_id: cmd_id,
                    mutation,
                }];
            }
        }
        KeyCode::Char('e' | 'd') => {
            if let Some(item) = items.get(app.inbox_cursor) {
                let mut cmds = Vec::new();
                // Flush any previously deferred archive before starting a new 10s undo window.
                if let Some(cmd) = app.force_flush_pending_archive() {
                    cmds.push(cmd);
                }
                // Keep `app.inbox` strictly reflecting authoritative server state;
                // `filtered_inbox_items` hides the deferred item during the 10s undo window.
                app.inbox_undo = Some(InboxUndo {
                    issue_id: item.issue_id,
                    previous: item.clone(),
                    at: Instant::now(),
                    deferred: true,
                });
                app.set_banner("Archived (press z to undo within 10s)", false);
                return cmds;
            }
        }
        KeyCode::Char('z') => {
            if let Some(undo) = app.inbox_undo.take() {
                if undo.deferred && undo.at.elapsed() <= Duration::from_secs(10) {
                    // Cancel deferred archive without overwriting newer server `unread`/fields.
                    app.set_banner("Archive cancelled — item restored", false);
                } else {
                    app.set_banner("Cannot undo: archive already persisted on server", true);
                }
            }
        }
        _ => {}
    }
    Vec::new()
}

fn handle_approvals_list_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    let list: Vec<_> = app.approvals.values().cloned().collect();
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => {
            app.approval_cursor = app.approval_cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if app.approval_cursor + 1 < list.len() {
                app.approval_cursor += 1;
            }
        }
        KeyCode::Enter => {
            if let Some(a) = list.get(app.approval_cursor) {
                app.push_nav_snapshot();
                app.open_approval_review(a.approval_id);
                return vec![BackendCmd::RefreshApproval {
                    approval_id: a.approval_id,
                }];
            }
        }
        _ => {}
    }
    Vec::new()
}

#[allow(clippy::too_many_lines)]
fn handle_approval_review_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    let Some(review) = app.approval_review.clone() else {
        return Vec::new();
    };
    if key.kind == KeyEventKind::Release {
        return Vec::new();
    }

    // Esc handling (§8.2):
    // - Before submit: defers without deciding, returns focus untouched.
    // - After submit (in flight): hides sheet while KEEPING approval_locks intact!
    if key.code == KeyCode::Esc {
        app.approval_review = None;
        app.pop_nav_snapshot();
        return Vec::new();
    }

    // Two-step confirmation dialog (Back focused first; ignore key-repeat!).
    if let Some((decision, cfocus)) = review.confirm {
        match key.code {
            KeyCode::Left
            | KeyCode::Right
            | KeyCode::Tab
            | KeyCode::BackTab
            | KeyCode::Char('h' | 'l') => {
                if let Some(r) = &mut app.approval_review {
                    let next = if cfocus == ConfirmFocus::Back {
                        ConfirmFocus::Confirm
                    } else {
                        ConfirmFocus::Back
                    };
                    r.confirm = Some((decision, next));
                }
            }
            KeyCode::Enter => {
                // Held Enter / repeat NEVER activates Confirm (§8.2 & §10.3).
                if key.kind == KeyEventKind::Repeat {
                    return Vec::new();
                }
                if cfocus == ConfirmFocus::Back {
                    if let Some(r) = &mut app.approval_review {
                        r.confirm = None;
                    }
                    return Vec::new();
                }
                // Revalidate host, identity, scope, revision, expiry, and viewport size.
                match app.revalidate_approval(&review) {
                    Ok(current) => {
                        let cmd_id = fresh_cmd_id();
                        app.approval_locks.insert(
                            current.approval_id,
                            ApprovalLock {
                                command_id: cmd_id,
                                decision,
                                base_revision: current.revision,
                                in_flight: true,
                                unknown_outcome: false,
                                message: Some("Submitting decision…".to_owned()),
                            },
                        );
                        if let Some(r) = &mut app.approval_review {
                            r.confirm = None;
                        }
                        return vec![BackendCmd::DecideApproval {
                            command_id: cmd_id,
                            approval_id: current.approval_id,
                            base_revision: current.revision,
                            decision,
                        }];
                    }
                    Err(reason) => {
                        if let Some(r) = &mut app.approval_review {
                            r.stale_reason = Some(reason.clone());
                            r.confirm = None;
                        }
                        app.set_banner(reason, true);
                    }
                }
            }
            _ => {}
        }
        return Vec::new();
    }

    // Main review controls: Defer (neutral) / Approve / Deny.
    let locked = app
        .approval_locks
        .get(&review.approval_id)
        .is_some_and(|l| l.in_flight || l.unknown_outcome);
    let expired_or_decided = app
        .approvals
        .get(&review.approval_id)
        .is_none_or(|a| a.state != ApprovalState::Pending || App::is_approval_expired(a));

    match key.code {
        KeyCode::PageDown => {
            if let Some(r) = &mut app.approval_review {
                r.impact_scroll = r.impact_scroll.saturating_add(4);
            }
        }
        KeyCode::PageUp => {
            if let Some(r) = &mut app.approval_review {
                r.impact_scroll = r.impact_scroll.saturating_sub(4);
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if let Some(r) = &mut app.approval_review {
                r.impact_scroll = r.impact_scroll.saturating_add(1);
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if let Some(r) = &mut app.approval_review {
                r.impact_scroll = r.impact_scroll.saturating_sub(1);
            }
        }
        KeyCode::Left | KeyCode::Char('h') | KeyCode::BackTab => {
            if let Some(r) = &mut app.approval_review {
                r.focus = match r.focus {
                    ApprovalFocus::Defer => ApprovalFocus::Deny,
                    ApprovalFocus::Approve => ApprovalFocus::Defer,
                    ApprovalFocus::Deny => ApprovalFocus::Approve,
                };
            }
        }
        KeyCode::Right | KeyCode::Char('l') | KeyCode::Tab => {
            if let Some(r) = &mut app.approval_review {
                r.focus = match r.focus {
                    ApprovalFocus::Defer => ApprovalFocus::Approve,
                    ApprovalFocus::Approve => ApprovalFocus::Deny,
                    ApprovalFocus::Deny => ApprovalFocus::Defer,
                };
            }
        }
        KeyCode::Enter if key.kind != KeyEventKind::Repeat => match review.focus {
            ApprovalFocus::Defer => {
                app.approval_review = None;
                app.pop_nav_snapshot();
            }
            ApprovalFocus::Approve | ApprovalFocus::Deny => {
                if app.is_undersized() {
                    app.set_banner("Resize >= 60x16 to confirm decision", true);
                } else if locked {
                    app.set_banner("Decision pending reconciliation", true);
                } else if expired_or_decided {
                    app.set_banner("Approval is expired or already decided", true);
                } else {
                    let decision = if review.focus == ApprovalFocus::Approve {
                        ApprovalDecision::Approve
                    } else {
                        ApprovalDecision::Deny
                    };
                    if let Some(r) = &mut app.approval_review {
                        r.confirm = Some((decision, ConfirmFocus::Back));
                    }
                }
            }
        },
        _ => {}
    }
    Vec::new()
}

fn handle_chat_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    match key.code {
        KeyCode::Char('e') => {
            if app.active_session().is_none() {
                app.set_banner("No verified session mapped for this project", true);
            } else {
                app.compose_active = true;
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.chat_scroll = app.chat_scroll.saturating_add(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.chat_scroll = app.chat_scroll.saturating_sub(1);
        }
        KeyCode::Char('n') => {
            // Project Chat is pinned to the project's lead session; only ordinary Chat cycles.
            if app.main_view == MainView::ProjectChat {
                return Vec::new();
            }
            // Cycle active session cleanly while preserving per-target drafts.
            if !app.sessions.is_empty() {
                let idx = app
                    .active_thread_id
                    .and_then(|tid| app.sessions.iter().position(|s| s.thread_id == tid))
                    .unwrap_or(0);
                let next = (idx + 1) % app.sessions.len();
                let tid = app.sessions[next].thread_id;
                app.active_thread_id = Some(tid);
                return vec![BackendCmd::SelectThread { thread_id: tid }];
            }
        }
        KeyCode::Char('o') => {
            app.main_view = MainView::FocusedIssues;
            app.focus = FocusPane::Main;
        }
        KeyCode::Char('r') => {
            if app.is_active_draft_quarantined() {
                app.set_banner("Sends suspended while verifying access", true);
                return Vec::new();
            }
            // Explicitly reconcile unknown delivery using the ORIGINAL idempotent CommandId
            // and original text so somad deduplicates without duplicate turns (#2).
            let mut cmds = Vec::new();
            if let Some(key) = app.current_draft_key()
                && let Some(DeliveryState::Unknown {
                    command_id,
                    text,
                    sent_after_seq,
                    ..
                }) = app.deliveries.get(&key).cloned()
            {
                app.deliveries.insert(
                    key.clone(),
                    DeliveryState::Sending {
                        command_id,
                        text: text.clone(),
                        sent_after_seq,
                    },
                );
                app.pending_chats.insert(command_id);
                cmds.push(BackendCmd::SendChat {
                    key: key.clone(),
                    command_id,
                    thread_id: key.thread_id,
                    text,
                });
            }
            if let Some(session) = app.active_session() {
                cmds.push(BackendCmd::SelectThread {
                    thread_id: session.thread_id,
                });
            }
            return cmds;
        }
        _ => {}
    }
    Vec::new()
}

fn handle_compose_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    if key.kind == KeyEventKind::Release {
        return Vec::new();
    }
    if key.code == KeyCode::Esc {
        app.compose_active = false;
        return Vec::new();
    }
    if app.is_active_draft_quarantined() {
        app.set_banner("Editing and sends suspended while verifying access", true);
        return Vec::new();
    }
    // Ctrl-G submits compose (§5.2 & §6.6).
    if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('g' | 'G'))
    {
        return submit_current_chat_draft(app);
    }
    match key.code {
        // Return ALWAYS inserts a newline in multi-line compose (§5.2).
        KeyCode::Enter => {
            app.insert_draft_text("\n");
        }
        KeyCode::Backspace => {
            app.pop_draft_grapheme();
        }
        KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            let mut buf = [0u8; 4];
            app.insert_draft_text(ch.encode_utf8(&mut buf));
        }
        _ => {}
    }
    Vec::new()
}

fn submit_current_chat_draft(app: &mut App) -> Vec<BackendCmd> {
    if app.is_active_draft_quarantined() {
        app.set_banner("Sends suspended while verifying access", true);
        return Vec::new();
    }
    let Some(key) = app.current_draft_key() else {
        app.set_banner("No active session to send message", true);
        return Vec::new();
    };
    let text = app.drafts.get(&key).cloned().unwrap_or_default();
    if text.trim().is_empty() {
        return Vec::new();
    }
    // Prevent blind resend when previous acknowledgement is unknown (§6.6).
    if matches!(
        app.deliveries.get(&key),
        Some(DeliveryState::Sending { .. })
    ) {
        app.set_banner("Message already in flight", true);
        return Vec::new();
    }
    if let Some(DeliveryState::Unknown { .. }) = app.deliveries.get(&key) {
        app.set_banner(
            "Previous delivery outcome unknown; reconcile (r) before resending",
            true,
        );
        return Vec::new();
    }
    let cmd_id = fresh_cmd_id();
    let sent_after_seq = app
        .sessions
        .iter()
        .find(|s| s.thread_id == key.thread_id)
        .map_or(synapse::ids::Sequence(0), |s| s.latest_sequence);
    app.deliveries.insert(
        key.clone(),
        DeliveryState::Sending {
            command_id: cmd_id,
            text: text.clone(),
            sent_after_seq,
        },
    );
    app.pending_chats.insert(cmd_id);
    app.compose_active = false;
    vec![BackendCmd::SendChat {
        key: key.clone(),
        command_id: cmd_id,
        thread_id: key.thread_id,
        text,
    }]
}

fn handle_filter_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    if key.kind == KeyEventKind::Release {
        return Vec::new();
    }
    match key.code {
        KeyCode::Esc | KeyCode::Enter => {
            app.filter_active = false;
        }
        KeyCode::Backspace => {
            app.filter_query.pop();
        }
        KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            app.filter_query.push(ch);
            app.issue_cursor = 0;
            app.inbox_cursor = 0;
        }
        _ => {}
    }
    Vec::new()
}

#[allow(clippy::too_many_lines)]
fn handle_issues_key(app: &mut App, key: KeyEvent, in_companion: bool) -> Vec<BackendCmd> {
    let list: Vec<_> = app.filtered_issues().into_iter().cloned().collect();
    match key.code {
        KeyCode::Char('v') => {
            if app.issues_layout == IssuesLayout::List {
                app.sync_selected_issue_from_cursor();
            }
            app.issues_layout = app.issues_layout.toggle();
            if app.issues_layout == IssuesLayout::Board {
                // Keep selected_lane aligned with the selected issue if possible.
                if let Some(sel) = app.selected_issue_id
                    && let Some(issue) = app.issues.get(&sel)
                {
                    let cols = app.workflow_columns(issue.project_id);
                    if let Some(pos) = cols.iter().position(|c| c.key == issue.status) {
                        app.selected_lane = pos;
                    }
                }
            } else {
                app.restore_issue_cursor_from_selected();
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if app.issues_layout == IssuesLayout::Board {
                let lane_issues: Vec<_> = app
                    .board_issues_in_selected_lane()
                    .into_iter()
                    .map(|i| i.issue_id)
                    .collect();
                if let Some(cur) = app
                    .selected_issue_id
                    .and_then(|id| lane_issues.iter().position(|x| *x == id))
                    && cur > 0
                {
                    app.selected_issue_id = Some(lane_issues[cur - 1]);
                }
            } else {
                app.issue_cursor = app.issue_cursor.saturating_sub(1);
                app.sync_selected_issue_from_cursor();
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if app.issues_layout == IssuesLayout::Board {
                let lane_issues: Vec<_> = app
                    .board_issues_in_selected_lane()
                    .into_iter()
                    .map(|i| i.issue_id)
                    .collect();
                let next = app
                    .selected_issue_id
                    .and_then(|id| lane_issues.iter().position(|x| *x == id))
                    .map_or(0, |cur| (cur + 1).min(lane_issues.len().saturating_sub(1)));
                if let Some(id) = lane_issues.get(next).copied() {
                    app.selected_issue_id = Some(id);
                }
            } else if app.issue_cursor + 1 < list.len() {
                app.issue_cursor += 1;
                app.sync_selected_issue_from_cursor();
            }
        }
        KeyCode::Left | KeyCode::Char('h') => {
            if app.issues_layout == IssuesLayout::Board {
                app.selected_lane = app.selected_lane.saturating_sub(1);
                app.sync_board_selection_to_lane();
            } else if app.main_view == MainView::Views {
                let idx = ViewsFilter::ALL
                    .iter()
                    .position(|f| *f == app.views_filter)
                    .unwrap_or(0);
                app.views_filter = ViewsFilter::ALL[idx.saturating_sub(1)];
            }
        }
        KeyCode::Right | KeyCode::Char('l') => {
            if app.issues_layout == IssuesLayout::Board {
                if let Some(pid) = app.active_project_id {
                    let count = app.workflow_columns(pid).len();
                    if app.selected_lane + 1 < count {
                        app.selected_lane += 1;
                    }
                    app.sync_board_selection_to_lane();
                }
            } else if app.main_view == MainView::Views {
                let idx = ViewsFilter::ALL
                    .iter()
                    .position(|f| *f == app.views_filter)
                    .unwrap_or(0);
                app.views_filter = ViewsFilter::ALL[(idx + 1).min(ViewsFilter::ALL.len() - 1)];
            }
        }
        KeyCode::Char('o') if in_companion => {
            app.push_nav_snapshot();
            app.main_view = MainView::FocusedIssues;
            app.focus = FocusPane::Main;
        }
        KeyCode::Char('m') => {
            if let Some(issue) = app.focused_issue().cloned() {
                let targets = app.workflow_columns(issue.project_id);
                if targets.is_empty() {
                    app.set_banner("No workflow columns configured", true);
                    return Vec::new();
                }
                let first_status = targets[0].key.clone();
                let iid = issue.issue_id;
                app.modal = Some(ModalOverlay::Move(TransitionModal {
                    issue_id: iid,
                    base_revision: issue.revision,
                    targets,
                    cursor: 0,
                    preview: None,
                    loading_preview: true,
                    focus_confirm: false,
                    error: None,
                }));
                return vec![BackendCmd::PreviewTransition {
                    issue_id: iid,
                    to_status: first_status,
                }];
            }
        }
        KeyCode::Enter => {
            if let Some(issue) = app.focused_issue().cloned() {
                let iid = issue.issue_id;
                app.selected_issue_id = Some(iid);
                app.push_nav_snapshot();
                app.inspector = InspectorView::IssueDetail {
                    issue_id: iid,
                    from_companion: in_companion,
                };
                app.inspector_open = true;
                app.focus = FocusPane::Inspector;
                app.record_recency(iid.to_string());
                return vec![BackendCmd::SelectIssue { issue_id: iid }];
            }
        }
        _ => {}
    }
    Vec::new()
}

fn handle_issue_detail_key(
    app: &mut App,
    key: KeyEvent,
    issue_id: synapse::ids::IssueId,
) -> Vec<BackendCmd> {
    match key.code {
        KeyCode::Char('e') => {
            let existing = app
                .comment_drafts
                .get(&(issue_id, None))
                .cloned()
                .unwrap_or_default();
            app.modal = Some(ModalOverlay::CommentCompose {
                issue_id,
                parent_comment_id: None,
                text: existing,
                error: None,
            });
        }
        KeyCode::Char('m') => {
            if let Some(issue) = app.issues.get(&issue_id).cloned() {
                let targets = app.workflow_columns(issue.project_id);
                if let Some(first) = targets.first().cloned() {
                    app.modal = Some(ModalOverlay::Move(TransitionModal {
                        issue_id,
                        base_revision: issue.revision,
                        targets,
                        cursor: 0,
                        preview: None,
                        loading_preview: true,
                        focus_confirm: false,
                        error: None,
                    }));
                    return vec![BackendCmd::PreviewTransition {
                        issue_id,
                        to_status: first.key,
                    }];
                }
            }
        }
        KeyCode::Char('l') => {
            if let Some(run) = app
                .runs_by_issue
                .get(&issue_id)
                .and_then(|m| m.values().last())
            {
                let rid = run.run_id;
                let from_companion = matches!(
                    app.inspector,
                    InspectorView::IssueDetail {
                        from_companion: true,
                        ..
                    }
                );
                app.push_nav_snapshot();
                app.inspector = InspectorView::RunLog {
                    run_id: rid,
                    issue_id,
                    from_companion,
                };
                return vec![BackendCmd::SelectRunLog { run_id: rid }];
            }
        }
        KeyCode::Char('p') => {
            app.modal = Some(ModalOverlay::CreateHandoff(HandoffModal {
                issue_id,
                to_address: String::new(),
                direction: HandoffDirection::CrossServer,
                active_field: 0,
                error: None,
            }));
        }
        KeyCode::Char('a') => {
            // Accept first pending peer handoff for this issue if authorized.
            if let Some(handoff) = app
                .handoffs
                .values()
                .find(|h| h.issue_id == issue_id && h.review_challenge_id.is_some())
                .cloned()
                && let Some(challenge_id) = handoff.review_challenge_id
            {
                let cmd_id = fresh_cmd_id();
                app.pending_handoffs.insert(cmd_id);
                return vec![BackendCmd::ReviewPeerHandoff {
                    command_id: cmd_id,
                    handoff_id: handoff.handoff_id,
                    challenge_id,
                    accept: true,
                }];
            }
        }
        KeyCode::Esc => {
            app.pop_nav_snapshot();
        }
        _ => {}
    }
    Vec::new()
}

fn handle_run_log_key(
    app: &mut App,
    key: KeyEvent,
    run_id: synapse::ids::RunId,
) -> Vec<BackendCmd> {
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => {
            if let Some(log) = app.run_logs.get_mut(&run_id) {
                log.scroll_up(1);
            }
        }
        KeyCode::PageUp => {
            if let Some(log) = app.run_logs.get_mut(&run_id) {
                log.scroll_up(10);
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if let Some(log) = app.run_logs.get_mut(&run_id) {
                log.scroll_down(1);
            }
        }
        KeyCode::PageDown => {
            if let Some(log) = app.run_logs.get_mut(&run_id) {
                log.scroll_down(10);
            }
        }
        KeyCode::Char('f') => {
            if let Some(log) = app.run_logs.get_mut(&run_id) {
                log.resume_follow();
            }
        }
        KeyCode::Esc => {
            app.pop_nav_snapshot();
        }
        _ => {}
    }
    Vec::new()
}

fn handle_projects_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => {
            app.projects_cursor = app.projects_cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if app.projects_cursor + 1 < app.projects.len() {
                app.projects_cursor += 1;
            }
        }
        KeyCode::Enter => {
            if let Some(proj) = app.projects.get(app.projects_cursor).cloned() {
                app.active_project_id = Some(proj.project_id);
                app.main_view = MainView::ProjectChat;
                app.inspector = InspectorView::IssuesCompanion;
                app.inspector_open = true;
                app.record_recency(proj.project_id.to_string());
                let mut cmds = vec![BackendCmd::SelectProject {
                    project_id: proj.project_id,
                }];
                if let Some(session) = app.active_session() {
                    cmds.push(BackendCmd::SelectThread {
                        thread_id: session.thread_id,
                    });
                }
                return cmds;
            }
        }
        _ => {}
    }
    Vec::new()
}

fn handle_docs_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => {
            app.docs_cursor = app.docs_cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if app.docs_cursor + 1 < app.docs.len() {
                app.docs_cursor += 1;
            }
        }
        KeyCode::Char('r') => {
            return vec![BackendCmd::LoadDocs {
                epoch: app.reset_epoch,
                workspace_id: app.active_workspace_id,
            }];
        }
        _ => {}
    }
    Vec::new()
}

#[allow(clippy::too_many_lines)]
fn handle_modal_key(app: &mut App, key: KeyEvent) -> Vec<BackendCmd> {
    if key.kind == KeyEventKind::Release {
        return Vec::new();
    }
    let Some(modal) = app.modal.clone() else {
        return Vec::new();
    };

    match modal {
        ModalOverlay::Help => {
            if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?')) {
                app.modal = None;
            }
            Vec::new()
        }
        ModalOverlay::GoChord => {
            app.modal = None;
            match key.code {
                KeyCode::Char('i') => activate_nav_item(app, NavItem::Inbox),
                KeyCode::Char('a') => activate_nav_item(app, NavItem::Approvals),
                KeyCode::Char('c') => activate_nav_item(app, NavItem::Chat),
                KeyCode::Char('d') => activate_nav_item(app, NavItem::Docs),
                KeyCode::Char('m') => {
                    app.views_filter = ViewsFilter::MyIssues;
                    activate_nav_item(app, NavItem::Views)
                }
                KeyCode::Char('t') => {
                    app.views_filter = ViewsFilter::AllIssues;
                    activate_nav_item(app, NavItem::Views)
                }
                KeyCode::Char('p') => activate_nav_item(app, NavItem::AllProjects),
                KeyCode::Char('s') => activate_nav_item(app, NavItem::AgentsSquads),
                KeyCode::Char('u') => activate_nav_item(app, NavItem::Autopilot),
                KeyCode::Char(',') => activate_nav_item(app, NavItem::Settings),
                _ => Vec::new(),
            }
        }
        ModalOverlay::Palette {
            mut query,
            mut cursor,
            invoking_focus,
        } => {
            let entries = app.palette_entries(&query);
            match key.code {
                KeyCode::Esc => {
                    app.modal = None;
                    app.focus = invoking_focus;
                }
                KeyCode::Up => {
                    cursor = cursor.saturating_sub(1);
                    app.modal = Some(ModalOverlay::Palette {
                        query,
                        cursor,
                        invoking_focus,
                    });
                }
                KeyCode::Down => {
                    if cursor + 1 < entries.len() {
                        cursor += 1;
                    }
                    app.modal = Some(ModalOverlay::Palette {
                        query,
                        cursor,
                        invoking_focus,
                    });
                }
                KeyCode::Backspace => {
                    query.pop();
                    app.modal = Some(ModalOverlay::Palette {
                        query,
                        cursor: 0,
                        invoking_focus,
                    });
                }
                KeyCode::Enter => {
                    app.modal = None;
                    if let Some(entry) = entries.get(cursor) {
                        return apply_palette_action(app, &entry.action);
                    }
                }
                KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    query.push(ch);
                    app.modal = Some(ModalOverlay::Palette {
                        query,
                        cursor: 0,
                        invoking_focus,
                    });
                }
                _ => {}
            }
            Vec::new()
        }
        ModalOverlay::Move(mut m) => match key.code {
            // Cancelling a run-start warning dispatches NOTHING (§6.4).
            KeyCode::Esc => {
                app.modal = None;
                Vec::new()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                m.cursor = m.cursor.saturating_sub(1);
                m.focus_confirm = false;
                m.loading_preview = true;
                m.preview = None;
                let to = m.targets[m.cursor].key.clone();
                let iid = m.issue_id;
                app.modal = Some(ModalOverlay::Move(m));
                vec![BackendCmd::PreviewTransition {
                    issue_id: iid,
                    to_status: to,
                }]
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if m.cursor + 1 < m.targets.len() {
                    m.cursor += 1;
                }
                m.focus_confirm = false;
                m.loading_preview = true;
                m.preview = None;
                let to = m.targets[m.cursor].key.clone();
                let iid = m.issue_id;
                app.modal = Some(ModalOverlay::Move(m));
                vec![BackendCmd::PreviewTransition {
                    issue_id: iid,
                    to_status: to,
                }]
            }
            KeyCode::Enter => {
                // Held Enter / key repeat NEVER confirms a move or starts a run (#4).
                if key.kind == KeyEventKind::Repeat {
                    return Vec::new();
                }
                let target = m.targets[m.cursor].clone();
                // Require an authoritative matching preview for the selected target (#6).
                let has_matching_preview = !m.loading_preview
                    && m.preview
                        .as_ref()
                        .is_some_and(|p| p.issue_id == m.issue_id && p.to_status == target.key);
                if !has_matching_preview {
                    m.error = Some(format!(
                        "Waiting for transition preview for '{}' before moving",
                        target.key
                    ));
                    app.modal = Some(ModalOverlay::Move(m));
                    return Vec::new();
                }
                let needs_warn =
                    m.preview.as_ref().is_some_and(|p| p.starts_run) || target.starts_run_on_enter;
                if needs_warn && !m.focus_confirm {
                    m.focus_confirm = true;
                    app.modal = Some(ModalOverlay::Move(m));
                    return Vec::new();
                }
                let cmd_id = fresh_cmd_id();
                app.pending_transitions.insert(cmd_id);
                app.modal = None;
                vec![BackendCmd::TransitionIssue {
                    command_id: cmd_id,
                    issue_id: m.issue_id,
                    base_revision: m.base_revision,
                    to_status: target.key,
                }]
            }
            _ => Vec::new(),
        },
        ModalOverlay::CreateIssue(mut m) => {
            if key.code == KeyCode::Esc {
                app.create_issue_drafts.insert(m.project_id, m);
                app.modal = None;
                return Vec::new();
            }
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('g' | 'G'))
            {
                let project_valid = app.projects.iter().any(|p| {
                    p.project_id == m.project_id && app.active_workspace_id == Some(p.workspace_id)
                });
                if !project_valid {
                    m.error = Some(
                        "Selected project is no longer available in active workspace".to_owned(),
                    );
                    app.modal = Some(ModalOverlay::CreateIssue(m));
                    return Vec::new();
                }
                if m.title.trim().is_empty() {
                    m.error = Some("Title is required".to_owned());
                    app.create_issue_drafts.insert(m.project_id, m.clone());
                    app.modal = Some(ModalOverlay::CreateIssue(m));
                    return Vec::new();
                }
                let title_trimmed = m.title.trim().to_owned();
                let id_key = (
                    m.project_id,
                    title_trimmed.clone(),
                    m.description.clone(),
                    App::priority_key(m.priority),
                );
                let cmd_id = *app
                    .create_issue_cmd_ids
                    .entry(id_key)
                    .or_insert_with(fresh_cmd_id);
                app.pending_creates.insert(
                    cmd_id,
                    (
                        m.project_id,
                        title_trimmed.clone(),
                        m.description.clone(),
                        m.priority,
                    ),
                );
                app.create_issue_drafts.insert(m.project_id, m.clone());
                app.modal = None;
                return vec![BackendCmd::CreateIssue {
                    command_id: cmd_id,
                    project_id: m.project_id,
                    title: title_trimmed,
                    description: m.description,
                    priority: m.priority,
                    parent_id: m.parent_id,
                    stage: m.stage,
                }];
            }
            match key.code {
                KeyCode::Tab => {
                    m.active_field = (m.active_field + 1) % 3;
                }
                KeyCode::Backspace => match m.active_field {
                    0 => {
                        m.title.pop();
                    }
                    1 => {
                        m.description.pop();
                    }
                    _ => {}
                },
                KeyCode::Enter if m.active_field == 1 => {
                    m.description.push('\n');
                }
                KeyCode::Left | KeyCode::Right if m.active_field == 2 => {
                    m.priority = match m.priority {
                        IssuePriority::Urgent => IssuePriority::High,
                        IssuePriority::High => IssuePriority::Medium,
                        IssuePriority::Medium => IssuePriority::Low,
                        IssuePriority::Low => IssuePriority::None,
                        IssuePriority::None => IssuePriority::Urgent,
                    };
                }
                KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    match m.active_field {
                        0 => m.title.push(ch),
                        1 => m.description.push(ch),
                        _ => {}
                    }
                }
                _ => {}
            }
            app.create_issue_drafts.insert(m.project_id, m.clone());
            app.modal = Some(ModalOverlay::CreateIssue(m));
            Vec::new()
        }
        ModalOverlay::CommentCompose {
            issue_id,
            parent_comment_id,
            mut text,
            mut error,
        } => {
            if key.code == KeyCode::Esc {
                app.comment_drafts
                    .insert((issue_id, parent_comment_id), text);
                app.modal = None;
                return Vec::new();
            }
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('g' | 'G'))
            {
                if text.trim().is_empty() {
                    error = Some("Comment cannot be empty".to_owned());
                    app.modal = Some(ModalOverlay::CommentCompose {
                        issue_id,
                        parent_comment_id,
                        text,
                        error,
                    });
                    return Vec::new();
                }
                let id_key = (issue_id, parent_comment_id, text.clone());
                let cmd_id = *app
                    .comment_cmd_ids
                    .entry(id_key)
                    .or_insert_with(fresh_cmd_id);
                app.comment_drafts
                    .insert((issue_id, parent_comment_id), text.clone());
                app.pending_comments
                    .insert(cmd_id, (issue_id, parent_comment_id, text.clone()));
                app.modal = None;
                return vec![BackendCmd::AddComment {
                    command_id: cmd_id,
                    issue_id,
                    parent_comment_id,
                    body: text,
                }];
            }
            match key.code {
                KeyCode::Enter => text.push('\n'),
                KeyCode::Backspace => {
                    text.pop();
                }
                KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    text.push(ch);
                }
                _ => {}
            }
            app.comment_drafts
                .insert((issue_id, parent_comment_id), text.clone());
            app.modal = Some(ModalOverlay::CommentCompose {
                issue_id,
                parent_comment_id,
                text,
                error,
            });
            Vec::new()
        }
        ModalOverlay::CreateHandoff(mut m) => {
            if key.code == KeyCode::Esc {
                app.modal = None;
                return Vec::new();
            }
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('g' | 'G'))
            {
                match crate::state::App::parse_qualified_address(&m.to_address) {
                    Ok(to) => {
                        let cmd_id = fresh_cmd_id();
                        app.pending_handoffs.insert(cmd_id);
                        app.modal = None;
                        return vec![BackendCmd::CreatePeerHandoff {
                            command_id: cmd_id,
                            direction: m.direction,
                            to,
                            issue_id: m.issue_id,
                        }];
                    }
                    Err(err) => {
                        m.error = Some(err);
                    }
                }
            }
            match key.code {
                KeyCode::Tab => m.active_field = (m.active_field + 1) % 2,
                KeyCode::Backspace if m.active_field == 0 => {
                    m.to_address.pop();
                }
                KeyCode::Left | KeyCode::Right if m.active_field == 1 => {
                    m.direction = match m.direction {
                        HandoffDirection::CrossServer => HandoffDirection::Lateral,
                        HandoffDirection::Lateral => HandoffDirection::Downward,
                        HandoffDirection::Downward => HandoffDirection::Upward,
                        HandoffDirection::Upward => HandoffDirection::CrossServer,
                    };
                }
                KeyCode::Char(ch)
                    if m.active_field == 0 && !key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    m.to_address.push(ch);
                }
                _ => {}
            }
            app.modal = Some(ModalOverlay::CreateHandoff(m));
            Vec::new()
        }
    }
}

fn apply_palette_action(app: &mut App, action: &PaletteAction) -> Vec<BackendCmd> {
    match *action {
        PaletteAction::Nav(view) => {
            app.main_view = view;
            app.focus = FocusPane::Main;
            Vec::new()
        }
        PaletteAction::OpenWorkspace(wid) => {
            app.active_workspace_id = Some(wid);
            vec![BackendCmd::SelectWorkspace { workspace_id: wid }]
        }
        PaletteAction::OpenProject(pid) => {
            app.active_project_id = Some(pid);
            app.main_view = MainView::ProjectChat;
            app.inspector = InspectorView::IssuesCompanion;
            app.inspector_open = true;
            app.record_recency(pid.to_string());
            let mut cmds = vec![BackendCmd::SelectProject { project_id: pid }];
            if let Some(session) = app.active_session() {
                cmds.push(BackendCmd::SelectThread {
                    thread_id: session.thread_id,
                });
            }
            cmds
        }
        PaletteAction::OpenIssue(iid) => {
            app.push_nav_snapshot();
            app.selected_issue_id = Some(iid);
            app.inspector = InspectorView::IssueDetail {
                issue_id: iid,
                from_companion: false,
            };
            app.inspector_open = true;
            app.focus = FocusPane::Inspector;
            app.record_recency(iid.to_string());
            vec![BackendCmd::SelectIssue { issue_id: iid }]
        }
        PaletteAction::OpenSession(tid) => {
            app.active_thread_id = Some(tid);
            app.main_view = MainView::Chat;
            app.focus = FocusPane::Main;
            app.record_recency(tid.to_string());
            vec![BackendCmd::SelectThread { thread_id: tid }]
        }
        PaletteAction::OpenApproval(aid) => {
            app.push_nav_snapshot();
            app.open_approval_review(aid);
            vec![BackendCmd::RefreshApproval { approval_id: aid }]
        }
        PaletteAction::SetIssuesLayout(layout) => {
            app.issues_layout = layout;
            Vec::new()
        }
        PaletteAction::ToggleInspector => {
            app.inspector_open = !app.inspector_open;
            Vec::new()
        }
        PaletteAction::Quit => {
            app.running = false;
            app.force_flush_pending_archive().into_iter().collect()
        }
    }
}
