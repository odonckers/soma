//! Ratatui rendering for `soma-tui` implementing §§4.1–4.4, §6, and §9 layouts.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use synapse::somad::{ApprovalState, Presence, RunState};

use crate::state::{
    App, ApprovalFocus, ConfirmFocus, DeliveryState, FocusPane, InspectorView, IssuesLayout,
    LayoutMode, MainView, ModalOverlay, NavItem, board_lane_count, classify_layout,
};
use crate::theme::{Theme, display_width, wrap_lines};

/// Renders the entire `App` frame into the given Ratatui `Frame`.
pub fn render(frame: &mut Frame<'_>, app: &mut App, theme: Theme) {
    let area = frame.area();
    app.cols = area.width;
    app.rows = area.height;
    if area.width == 0 || area.height == 0 {
        return;
    }

    match classify_layout(area.width, area.height) {
        LayoutMode::Wide => render_wide(frame, area, app, theme),
        LayoutMode::Standard => render_single_pane(frame, area, app, theme, false),
        LayoutMode::Compact => render_single_pane(frame, area, app, theme, true),
        LayoutMode::Undersized => render_undersized(frame, area, app, theme),
    }

    if let Some(modal) = app.modal.clone() {
        render_modal(frame, area, app, theme, &modal);
    }
}

#[allow(clippy::cast_possible_truncation)]
fn render_wide(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let cols = usize::from(area.width);
    let rows = usize::from(area.height);
    // Exact §4.1 widths: Sidebar=22, div=1 (1-based col 23), Main=cols-66, div=1 (1-based col 78 at 120), Inspector=42.
    let sidebar_w = 22usize;
    let inspector_w = 42usize;
    let main_w = cols.saturating_sub(sidebar_w + 1 + 1 + inspector_w);
    let div1_x = sidebar_w;
    let div2_x = sidebar_w + 1 + main_w;

    // Header row (y = 0)
    let ws_name = app.active_workspace().map_or("ws", |w| w.slug.as_str());
    let h_left = theme.fit_exact(&format!("{} / {ws_name}", app.endpoint_label), sidebar_w);
    let h_mid = theme.fit_exact(&main_header_title(app), main_w);
    let h_right = theme.fit_exact(
        &format!("{} [{}]", inspector_header_title(app), app.mode_label()),
        inspector_w,
    );
    let header_line = Line::from(vec![
        Span::styled(h_left, theme.header()),
        Span::styled(theme.v_div(), theme.divider(false)),
        Span::styled(h_mid, theme.header()),
        Span::styled(theme.v_div(), theme.divider(false)),
        Span::styled(h_right, theme.header()),
    ]);
    frame.render_widget(Paragraph::new(header_line), Rect::new(0, 0, area.width, 1));

    // Divider row (y = 1)
    if rows >= 2 {
        let div_str = theme.divider_row(cols, &[div1_x, div2_x]);
        frame.render_widget(
            Paragraph::new(Span::styled(div_str, theme.divider(false))),
            Rect::new(0, 1, area.width, 1),
        );
    }

    // Body area (y = 2 .. rows - 1)
    let body_h = area.height.saturating_sub(3);
    if body_h > 0 {
        let sidebar_rect = Rect::new(0, 2, sidebar_w as u16, body_h);
        let div1_rect = Rect::new(div1_x as u16, 2, 1, body_h);
        let main_rect = Rect::new((div1_x + 1) as u16, 2, main_w as u16, body_h);
        let div2_rect = Rect::new(div2_x as u16, 2, 1, body_h);
        let insp_rect = Rect::new((div2_x + 1) as u16, 2, inspector_w as u16, body_h);

        render_sidebar(frame, sidebar_rect, app, theme);
        render_vdivider(
            frame,
            div1_rect,
            theme,
            matches!(app.focus, FocusPane::Sidebar | FocusPane::Main),
        );
        render_main(frame, main_rect, app, theme, false);
        render_vdivider(
            frame,
            div2_rect,
            theme,
            matches!(app.focus, FocusPane::Main | FocusPane::Inspector),
        );
        if app.inspector_open {
            render_inspector(frame, insp_rect, app, theme);
        } else {
            let lines = vec![Line::from(Span::styled(
                theme.fit_exact("  (inspector hidden: press i)", inspector_w),
                theme.muted(),
            ))];
            frame.render_widget(Paragraph::new(lines), insp_rect);
        }
    }

    // Key bar (y = rows - 1)
    if rows >= 3 {
        render_keybar(
            frame,
            Rect::new(0, area.height - 1, area.width, 1),
            app,
            theme,
            false,
        );
    }
}

fn render_single_pane(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme, compact: bool) {
    let cols = usize::from(area.width);
    let rows = usize::from(area.height);
    let ws_name = app.active_workspace().map_or("ws", |w| w.slug.as_str());
    let mode = app.mode_label();
    let tag = if compact {
        "COMPACT"
    } else {
        app.conn.short_label()
    };
    let header_text = format!(
        "{}/{ws_name} | {} [{mode} | {tag}]",
        app.endpoint_label,
        if app.focus == FocusPane::Inspector && app.inspector_open {
            inspector_header_title(app)
        } else {
            main_header_title(app)
        }
    );
    frame.render_widget(
        Paragraph::new(Span::styled(
            theme.fit_exact(&header_text, cols),
            theme.header(),
        )),
        Rect::new(0, 0, area.width, 1),
    );
    if rows >= 2 {
        frame.render_widget(
            Paragraph::new(Span::styled(
                theme.divider_row(cols, &[]),
                theme.divider(false),
            )),
            Rect::new(0, 1, area.width, 1),
        );
    }
    let body_h = area.height.saturating_sub(3);
    if body_h > 0 {
        let body_rect = Rect::new(0, 2, area.width, body_h);
        if app.focus == FocusPane::Sidebar {
            render_sidebar(frame, body_rect, app, theme);
        } else if (app.focus == FocusPane::Inspector && app.inspector_open)
            || app.approval_review.is_some()
        {
            render_inspector(frame, body_rect, app, theme);
        } else {
            render_main(frame, body_rect, app, theme, compact);
        }
    }
    if rows >= 3 {
        render_keybar(
            frame,
            Rect::new(0, area.height - 1, area.width, 1),
            app,
            theme,
            compact,
        );
    }
}

fn render_undersized(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let w = usize::from(area.width);
    let h = usize::from(area.height);
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(h);
    let title = format!(
        "{} [{}x{}]",
        main_header_title(app),
        area.width,
        area.height
    );
    lines.push(Line::from(Span::styled(
        theme.fit_exact(&title, w),
        theme.header(),
    )));
    if h >= 2 {
        let obj = app
            .selected_issue_id
            .and_then(|id| app.issues.get(&id))
            .map_or_else(|| app.endpoint_label.clone(), |i| i.key.as_str().to_owned());
        lines.push(Line::from(theme.fit_exact(&format!("ID: {obj}"), w)));
    }
    if h >= 3 {
        lines.push(Line::from(Span::styled(
            theme.fit_exact("Resize >= 60x16 for full view", w),
            theme.warning(),
        )));
    }
    if h >= 4 {
        lines.push(Line::from(
            theme.fit_exact("Decisions disabled; draft preserved", w),
        ));
    }
    if h >= 5 {
        lines.push(Line::from(Span::styled(
            theme.fit_exact(":cmd  q:quit", w),
            theme.keybar(),
        )));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_vdivider(frame: &mut Frame<'_>, area: Rect, theme: Theme, active: bool) {
    let v = theme.v_div();
    let style = theme.divider(active);
    let lines: Vec<Line<'static>> = (0..area.height)
        .map(|_| Line::from(Span::styled(v, style)))
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_keybar(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme, compact: bool) {
    let w = usize::from(area.width);
    let hints = if let Some((msg, is_err)) = &app.status_banner {
        let prefix = if *is_err { "[ERR] " } else { "" };
        format!("{prefix}{msg}  |  ?:help q:quit")
    } else if let Some(gap) = &app.stream_gap_notice {
        format!("[GAP] {gap}  |  ?:help q:quit")
    } else if app.compose_active {
        "COMPOSE  Enter:newline  Ctrl-G:send  Esc:exit".to_owned()
    } else if app.filter_active {
        format!("FILTER: {}_  Enter/Esc:done", app.filter_query)
    } else if app.approval_review.is_some() {
        "REVIEW  Tab/<-/->:move  Enter:select  Esc:defer".to_owned()
    } else if compact {
        ":cmd g:nav Esc:back ?:help q:quit".to_owned()
    } else {
        ":cmd Tab:pane j/k:nav Enter:open c:new m:move v:view i:insp e:compose ?:help q:quit"
            .to_owned()
    };
    let status = format!("[{} | {}]", app.mode_label(), app.conn.short_label());
    let status_w = display_width(&status);
    let left_w = w.saturating_sub(status_w + 1);
    let line = format!("{} {status}", theme.fit_exact(&hints, left_w));
    frame.render_widget(
        Paragraph::new(Span::styled(theme.fit_exact(&line, w), theme.keybar())),
        area,
    );
}

fn main_header_title(app: &App) -> String {
    match app.main_view {
        MainView::ProjectChat => {
            let proj = app.active_project().map_or("project", |p| p.name.as_str());
            format!("Projects > {proj} (Chat)")
        }
        MainView::FocusedIssues => {
            let proj = app.active_project().map_or("Issues", |p| p.name.as_str());
            format!("{proj} [{}] v:toggle", app.issues_layout.label())
        }
        MainView::Views => format!(
            "Views: {} [{}]",
            app.views_filter.label(),
            app.issues_layout.label()
        ),
        other => other.title().to_owned(),
    }
}

fn inspector_header_title(app: &App) -> String {
    match &app.inspector {
        InspectorView::IssuesCompanion => format!("Issues [{}]", app.issues_layout.label()),
        InspectorView::OverviewCompanion => "Overview".to_owned(),
        InspectorView::IssueDetail { issue_id, .. } => app.issues.get(issue_id).map_or_else(
            || "Issue Detail".to_owned(),
            |i| format!("{} [{}]", i.key, i.status),
        ),
        InspectorView::RunLog { run_id, .. } => {
            let follow = app.run_logs.get(run_id).map_or("[FOLLOW]", |l| {
                if l.follow { "[FOLLOW]" } else { "[PAUSED]" }
            });
            format!("Run Log {follow}")
        }
        InspectorView::ApprovalReview { .. } => "Approval Review".to_owned(),
    }
}

fn render_sidebar(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    if !app.ps.catalog.hosts.is_empty() || !app.ps.profiles.is_empty() {
        render_profiles_spaces_sidebar(frame, area, app, theme);
        return;
    }
    let w = usize::from(area.width);
    let unread = app.unread_inbox_count();
    let pending = app.pending_approvals_count();
    let sidebar_focused = app.focus == FocusPane::Sidebar;
    let mut lines: Vec<Line<'static>> = Vec::new();

    for (idx, item) in NavItem::ALL.iter().enumerate() {
        let is_cursor = sidebar_focused && app.sidebar_cursor == idx;
        let is_active = nav_matches_view(*item, app.main_view);
        let badge = match item {
            NavItem::Inbox if unread > 0 => format!(" ({unread})"),
            NavItem::Approvals if pending > 0 => format!(" ({pending})"),
            NavItem::PinnedProjects => format!(" ({})", app.pinned_project_ids.len()),
            _ => String::new(),
        };
        let prefix = theme.focus_select_prefix(is_cursor, is_active);
        let text = format!("{prefix}{}{badge}", item.label());
        lines.push(Line::from(Span::styled(
            theme.fit_exact(&text, w),
            theme.row(is_cursor, is_active),
        )));
    }

    lines.push(Line::from(Span::styled(
        theme.divider_row(w, &[]),
        theme.divider(false),
    )));
    let conn_line = format!(" {} ({})", app.conn.short_label(), app.transport_label);
    lines.push(Line::from(Span::styled(
        theme.fit_exact(&conn_line, w),
        match app.conn {
            crate::state::ConnBadge::Connected { .. } => theme.success(),
            crate::state::ConnBadge::Denied { .. } | crate::state::ConnBadge::Offline { .. } => {
                theme.danger()
            }
            _ => theme.warning(),
        },
    )));
    if !app.hosts.is_empty() {
        let peers = app
            .hosts
            .values()
            .filter(|h| h.presence != Presence::Offline)
            .count();
        lines.push(Line::from(Span::styled(
            theme.fit_exact(&format!(" Peers online: {peers}/{}", app.hosts.len()), w),
            theme.muted(),
        )));
    }

    frame.render_widget(Paragraph::new(lines), area);
}

#[allow(clippy::too_many_lines)]
fn render_profiles_spaces_sidebar(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    use crate::profiles_spaces::{ProfilesSpacesState, SidebarRow};
    let w = usize::from(area.width);
    let h = usize::from(area.height);
    let sidebar_focused = app.focus == FocusPane::Sidebar;
    let ascii = theme.ascii || !theme.color;
    let ws_label = app
        .active_workspace()
        .map_or("default", |ws| ws.slug.as_str());

    let rows = app.ps.build_sidebar_rows(ws_label);
    let mut lines: Vec<Line<'static>> = Vec::new();
    let max_body = h.saturating_sub(2); // reserve divider + Space rail

    for (idx, row) in rows.iter().enumerate() {
        if lines.len() >= max_body {
            break;
        }
        let is_cursor = sidebar_focused && app.sidebar_cursor == idx;
        let is_selected = app.ps.focused_row_id.as_ref() == Some(&row.id());
        let prefix = theme.focus_select_prefix(is_cursor, is_selected);
        let text = match row {
            SidebarRow::SpaceHeading {
                profile_name,
                space_name,
                cue,
                ..
            } => format!("{prefix}[{cue}] {space_name} ({profile_name})"),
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
                    "{prefix}Fav: {}@{}{}",
                    entry.bot_display_name,
                    entry.daemon_name.as_str(),
                    off
                )
            }
            SidebarRow::NodeHeader {
                host,
                active_workspace_label,
            } => {
                let off = if host.availability == synapse::somad::CatalogAvailability::Online {
                    ""
                } else {
                    " [OFF]"
                };
                format!(
                    "{prefix}{} ({active_workspace_label}){off}",
                    host.daemon_name.as_str()
                )
            }
            SidebarRow::TeamFolder {
                name, collapsed, ..
            } => {
                let fold = if *collapsed {
                    if ascii { ">" } else { "▸" }
                } else if ascii {
                    "v"
                } else {
                    "▾"
                };
                format!("{prefix}{fold} {name}")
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
                    ascii,
                );
                let off = if *peer_offline { " [OFFLINE]" } else { "" };
                format!("{prefix}{indent}{} {badge}{off}", entry.display_name)
            }
        };
        let style = match row {
            SidebarRow::SpaceHeading { .. } | SidebarRow::NodeHeader { .. } => {
                if is_cursor {
                    theme.row(true, is_selected)
                } else {
                    theme.header()
                }
            }
            _ => theme.row(is_cursor, is_selected),
        };
        lines.push(Line::from(Span::styled(theme.fit_exact(&text, w), style)));
    }

    if app.ps.fence.quarantine_active && lines.len() < max_body {
        lines.push(Line::from(Span::styled(
            theme.fit_exact(" [VERIFYING ACCESS...]", w),
            theme.warning(),
        )));
    }

    while lines.len() < max_body {
        lines.push(Line::from(Span::raw(" ".repeat(w))));
    }

    // Divider + Profile-separated bottom Space rail (`○ ☆ | △`)
    if h >= 2 {
        lines.push(Line::from(Span::styled(
            theme.divider_row(w, &[]),
            theme.divider(false),
        )));
    }
    if h >= 1 {
        let grouped = app.ps.spaces_grouped_by_profile();
        let mut rail_parts: Vec<String> = Vec::new();
        for (_pid, spaces) in grouped {
            let group_str: Vec<String> = spaces
                .iter()
                .map(|s| {
                    let active = app.ps.active_space_id == Some(s.space_id);
                    if active {
                        format!("[{}]", s.cue)
                    } else {
                        s.cue.clone()
                    }
                })
                .collect();
            rail_parts.push(group_str.join(" "));
        }
        let rail = format!("Sp: {}", rail_parts.join(" | "));
        lines.push(Line::from(Span::styled(
            theme.fit_exact(&rail, w),
            theme.muted(),
        )));
    }

    frame.render_widget(Paragraph::new(lines), area);
}

fn nav_matches_view(item: NavItem, view: MainView) -> bool {
    matches!(
        (item, view),
        (NavItem::Inbox, MainView::Inbox)
            | (NavItem::Approvals, MainView::Approvals)
            | (NavItem::Chat, MainView::Chat)
            | (NavItem::Docs, MainView::Docs)
            | (NavItem::Views, MainView::Views)
            | (
                NavItem::PinnedProjects,
                MainView::ProjectChat | MainView::FocusedIssues
            )
            | (NavItem::AllProjects, MainView::Projects)
            | (NavItem::AgentsSquads, MainView::AgentsSquads)
            | (NavItem::Autopilot, MainView::Autopilot)
            | (NavItem::Settings, MainView::Settings)
    )
}

fn render_main(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme, compact: bool) {
    // Surface connection denial/offline clearly on main pane if disconnected.
    if let crate::state::ConnBadge::Denied { reason } = &app.conn {
        render_notice_block(frame, area, theme, "Access Denied", reason, true);
        return;
    }

    match app.main_view {
        MainView::Inbox => render_inbox(frame, area, app, theme),
        MainView::Approvals => render_approvals_queue(frame, area, app, theme),
        MainView::ProjectChat | MainView::Chat => render_chat(frame, area, app, theme, compact),
        MainView::FocusedIssues | MainView::Views => {
            render_issues_collection(frame, area, app, theme, app.focus == FocusPane::Main);
        }
        MainView::Projects => render_projects_list(frame, area, app, theme),
        MainView::Docs => render_docs(frame, area, app, theme),
        MainView::AgentsSquads => render_agents_squads(frame, area, app, theme),
        MainView::Autopilot => render_autopilot(frame, area, app, theme),
        MainView::Settings => render_settings(frame, area, app, theme),
        MainView::BotView => render_bot_view(frame, area, app, theme),
        MainView::NodePanel => render_node_panel(frame, area, app, theme),
    }
}

#[allow(clippy::too_many_lines)]
fn render_bot_view(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    use crate::profiles_spaces::{BotViewMode, ProfilesSpacesState};
    let w = usize::from(area.width);
    if app.ps.fence.quarantine_active {
        render_notice_block(
            frame,
            area,
            theme,
            "Verifying access",
            "Unverified bot data hidden while permissions are rechecked.",
            false,
        );
        return;
    }
    let Some(bot) = app.ps.open_bot_entry() else {
        render_notice_block(
            frame,
            area,
            theme,
            "Bot",
            "Select a bot from the sidebar",
            false,
        );
        return;
    };
    let mode = BotViewMode::from_flags(bot.bot_role, bot.direct_chat_allowed);
    let mut lines: Vec<Line<'static>> = Vec::new();
    match mode {
        BotViewMode::WorkerDirectChat => {
            lines.push(Line::from(Span::styled(
                theme.fit_exact(&format!("Main chat > {} [worker]", bot.display_name), w),
                theme.header(),
            )));
            lines.push(Line::from(Span::styled(
                theme.fit_exact("  Standing orchestrator thread (g o: return)", w),
                theme.muted(),
            )));
            lines.push(Line::from(Span::styled(
                theme.fit_exact(
                    &format!(
                        "  Waiting ({}/{}) | In progress ({}/{})",
                        bot.waiting_count,
                        bot.max_waiting.map_or("inf".to_owned(), |v| v.to_string()),
                        bot.in_progress_count,
                        bot.max_in_progress
                            .map_or("inf".to_owned(), |v| v.to_string()),
                    ),
                    w,
                ),
                theme.base(),
            )));
        }
        BotViewMode::WorkerNoChat => {
            lines.push(Line::from(Span::styled(
                theme.fit_exact(
                    &format!("Tasks: {} [worker . no-chat]", bot.display_name),
                    w,
                ),
                theme.header(),
            )));
            lines.push(Line::from(Span::styled(
                theme.fit_exact("  Master-detail (direct chat disabled)", w),
                theme.muted(),
            )));
            lines.push(Line::from(Span::styled(
                theme.fit_exact(
                    &format!(
                        "  Waiting: {} | In progress: {} | Selection never starts work",
                        bot.waiting_count, bot.in_progress_count
                    ),
                    w,
                ),
                theme.base(),
            )));
        }
        BotViewMode::LeadDirectChat => {
            lines.push(Line::from(Span::styled(
                theme.fit_exact(&format!("Main chat > {} [lead]", bot.display_name), w),
                theme.header(),
            )));
            lines.push(Line::from(Span::styled(
                theme.fit_exact("  Squad intake & Project Sets (zero personal slots)", w),
                theme.muted(),
            )));
        }
        BotViewMode::LeadNoChat => {
            lines.push(Line::from(Span::styled(
                theme.fit_exact(
                    &format!("Project Sets: {} [lead . no-chat]", bot.display_name),
                    w,
                ),
                theme.header(),
            )));
            lines.push(Line::from(Span::styled(
                theme.fit_exact("  Master-detail squad intake (zero personal slots)", w),
                theme.muted(),
            )));
        }
    }
    if let Some(snap) = &app.ps.bot_inspector.snapshot {
        let cost = ProfilesSpacesState::format_cost_usage(&snap.cost_usage);
        lines.push(Line::from(Span::styled(
            theme.fit_exact(&format!("  Cost: {cost}"), w),
            theme.muted(),
        )));
    }
    if mode.allows_direct_chat() {
        let h = usize::from(area.height);
        let composer_h = 3usize.min(h.saturating_sub(lines.len() + 1));
        let body_h = h.saturating_sub(lines.len() + 1 + composer_h);
        let receipt_lines: Vec<String> = if matches!(mode, BotViewMode::LeadDirectChat) {
            app.ps
                .routing_receipts
                .iter()
                .filter(|r| {
                    r.lead_bot_id == bot.bot_id
                        && app
                            .ps
                            .active_profile_id
                            .is_none_or(|pid| r.profile_id == pid)
                })
                .map(|receipt| {
                    let chip = ProfilesSpacesState::format_routing_receipt_chip(
                        receipt,
                        app.ps.fence.receipts_hidden,
                    );
                    format!("  {chip}")
                })
                .collect()
        } else {
            Vec::new()
        };
        let receipts_budget = receipt_lines.len().min(body_h / 3);
        let r_start = receipt_lines.len().saturating_sub(receipts_budget);
        for l in &receipt_lines[r_start..] {
            lines.push(Line::from(Span::styled(
                theme.fit_exact(l, w),
                theme.accent(),
            )));
        }
        let transcript_h = body_h.saturating_sub(receipts_budget);
        let mut transcript: Vec<String> = Vec::new();
        if let Some(session) = app.active_session() {
            let turns = app
                .turns_by_thread
                .get(&session.thread_id)
                .map_or(&[][..], Vec::as_slice);
            for turn in turns {
                let who = App::format_origin(&turn.origin);
                for l in wrap_lines(&format!("{who}: {}", turn.text), w.saturating_sub(2)) {
                    transcript.push(format!(" {l}"));
                }
            }
        }
        let t_start = transcript.len().saturating_sub(transcript_h);
        for l in &transcript[t_start..] {
            lines.push(Line::from(Span::styled(
                theme.fit_exact(l, w),
                theme.base(),
            )));
        }
        lines.push(Line::from(Span::styled(
            theme.divider_row(w, &[]),
            theme.divider(app.compose_active),
        )));
        let draft_lines: Vec<String> = if app.is_active_draft_quarantined() {
            vec![" [Verifying access — sends suspended]".to_owned()]
        } else if app.current_draft().is_empty() {
            if app.compose_active {
                vec![" [COMPOSE] _".to_owned()]
            } else {
                vec![" (press e to compose, Ctrl-G to send)".to_owned()]
            }
        } else {
            let raw = if app.compose_active {
                format!("[COMPOSE] {}_", app.current_draft())
            } else {
                app.current_draft().to_owned()
            };
            wrap_lines(&raw, w.saturating_sub(2))
                .into_iter()
                .map(|l| format!(" {l}"))
                .collect()
        };
        let d_start = draft_lines.len().saturating_sub(composer_h.max(1));
        for l in &draft_lines[d_start..] {
            lines.push(Line::from(Span::styled(
                theme.fit_exact(l, w),
                theme.accent(),
            )));
        }
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_node_panel(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    if app.ps.fence.quarantine_active {
        render_notice_block(
            frame,
            area,
            theme,
            "Verifying access",
            "Unverified node data hidden while permissions are rechecked.",
            false,
        );
        return;
    }
    let w = usize::from(area.width);
    let target_host = app.ps.open_node_panel_host;
    let host_label = target_host
        .and_then(|hid| app.ps.catalog.hosts.get(&hid))
        .map_or("Node Panel", |h| h.daemon_name.as_str());
    let mut lines = vec![Line::from(Span::styled(
        theme.fit_exact(
            &format!("{host_label} — Bots, Tasks, Projects, Autopilot & Vaults"),
            w,
        ),
        theme.header(),
    ))];
    for bot in app
        .ps
        .catalog
        .bots
        .values()
        .filter(|b| target_host.is_none_or(|hid| b.host_id == hid))
    {
        lines.push(Line::from(Span::styled(
            theme.fit_exact(
                &format!(
                    "  {}  W:{} R:{}",
                    bot.display_name, bot.waiting_count, bot.in_progress_count
                ),
                w,
            ),
            theme.base(),
        )));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_notice_block(
    frame: &mut Frame<'_>,
    area: Rect,
    theme: Theme,
    title: &str,
    body: &str,
    danger: bool,
) {
    let w = usize::from(area.width);
    let mut lines = vec![Line::from(Span::styled(
        theme.fit_exact(&format!(" [{title}]"), w),
        if danger {
            theme.danger()
        } else {
            theme.warning()
        },
    ))];
    for l in wrap_lines(body, w.saturating_sub(2)) {
        lines.push(Line::from(format!(" {l}")));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_inbox(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let w = usize::from(area.width);
    let mut lines = Vec::new();
    let tabs = format!(
        " {} | {} | {}   (u:read e:archive z:undo)",
        if app.inbox_tab == crate::state::InboxTab::Inbox {
            "[Inbox]"
        } else {
            "Inbox"
        },
        if app.inbox_tab == crate::state::InboxTab::Snoozed {
            "[Snoozed]"
        } else {
            "Snoozed"
        },
        if app.inbox_tab == crate::state::InboxTab::Archived {
            "[Archived]"
        } else {
            "Archived"
        },
    );
    lines.push(Line::from(Span::styled(
        theme.fit_exact(&tabs, w),
        theme.muted(),
    )));

    let items = app.filtered_inbox_items();
    if items.is_empty() {
        lines.push(Line::from(" All caught up"));
    } else {
        for (idx, item) in items.iter().enumerate() {
            let focused = app.focus == FocusPane::Main && app.inbox_cursor == idx;
            let prefix = theme.focus_select_prefix(focused, item.unread);
            let unread_tag = if item.unread { " [UNREAD]" } else { "" };
            let text = theme.truncate_with_id(
                item.issue_key.as_str(),
                &format!("{}{unread_tag}", item.title),
                w.saturating_sub(display_width(&prefix)),
            );
            lines.push(Line::from(Span::styled(
                theme.fit_exact(&format!("{prefix}{text}"), w),
                theme.row(focused, item.unread),
            )));
        }
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_approvals_queue(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let w = usize::from(area.width);
    let mut lines = vec![Line::from(Span::styled(
        theme.fit_exact(" Pending Approvals (Enter: review, never auto-focused)", w),
        theme.muted(),
    ))];
    if app.approvals.is_empty() {
        lines.push(Line::from(" No approvals pending"));
    } else {
        for (idx, approval) in app.approvals.values().enumerate() {
            let focused = app.focus == FocusPane::Main && app.approval_cursor == idx;
            let locked = app
                .approval_locks
                .get(&approval.approval_id)
                .is_some_and(|l| l.in_flight || l.unknown_outcome);
            let state_tag = if App::is_approval_expired(approval) {
                "[EXPIRED]"
            } else if locked {
                "[PENDING-LOCK]"
            } else {
                match approval.state {
                    ApprovalState::Pending => "[PENDING]",
                    ApprovalState::Approved => "[APPROVED]",
                    ApprovalState::Denied => "[DENIED]",
                    ApprovalState::Expired => "[EXPIRED]",
                }
            };
            let prefix =
                theme.focus_select_prefix(focused, approval.state == ApprovalState::Pending);
            let row = format!("{prefix}{state_tag} {}", approval.requested_action);
            lines.push(Line::from(Span::styled(
                theme.fit_exact(&row, w),
                theme.row(focused, approval.state == ApprovalState::Pending),
            )));
        }
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_chat(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme, compact: bool) {
    let w = usize::from(area.width);
    let h = usize::from(area.height);
    if h == 0 {
        return;
    }

    let composer_h = if compact { 3 } else { 4 }.min(h);
    let transcript_h = h.saturating_sub(composer_h + 2);

    let mut transcript: Vec<String> = Vec::new();
    if app.is_active_draft_quarantined() {
        transcript.push(" [Verifying access — transcript hidden]".to_owned());
    } else if let Some(session) = app.active_session() {
        let turns = app
            .turns_by_thread
            .get(&session.thread_id)
            .map_or(&[][..], Vec::as_slice);
        for turn in turns {
            let who = App::format_origin(&turn.origin);
            let wrapped = wrap_lines(&format!("{who}: {}", turn.text), w.saturating_sub(2));
            for l in wrapped {
                transcript.push(format!(" {l}"));
            }
        }
        if let Some(bufs) = app.streaming_by_thread.get(&session.thread_id) {
            for delta in bufs.values() {
                for l in wrap_lines(&format!("[streaming] {delta}"), w.saturating_sub(2)) {
                    transcript.push(format!(" {l}"));
                }
            }
        }
    } else {
        transcript.push(" No active chat session yet. Waiting for somad…".to_owned());
    }

    let total = transcript.len();
    let end = total.saturating_sub(app.chat_scroll.min(total));
    let start = end.saturating_sub(transcript_h);
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(h);
    for l in &transcript[start..end] {
        lines.push(Line::from(theme.fit_exact(l, w)));
    }
    while lines.len() < transcript_h {
        lines.push(Line::from(""));
    }

    // Audience label directly above composer (§6.6)
    let audience = format!(" {} ", app.current_audience_label());
    let delivery_tag = match app.current_delivery() {
        DeliveryState::Idle => "",
        DeliveryState::Sending { .. } => " [SENDING]",
        DeliveryState::Delivered { .. } => " [DELIVERED]",
        DeliveryState::Rejected { .. } => " [REJECTED]",
        DeliveryState::Unknown { .. } => " [UNKNOWN DELIVERY - r:reconcile]",
    };
    lines.push(Line::from(Span::styled(
        theme.fit_exact(&format!("{audience}{delivery_tag}"), w),
        theme.accent(),
    )));
    lines.push(Line::from(Span::styled(
        theme.divider_row(w, &[]),
        theme.divider(app.compose_active),
    )));

    let draft_text = app.current_draft();
    let draft_lines = if app.is_active_draft_quarantined() {
        vec![" [Verifying access — sends suspended]".to_owned()]
    } else if draft_text.is_empty() {
        vec![if app.compose_active {
            " _".to_owned()
        } else {
            " (press e to compose, Ctrl-G to send)".to_owned()
        }]
    } else {
        wrap_lines(draft_text, w.saturating_sub(2))
            .into_iter()
            .map(|l| format!(" {l}"))
            .collect()
    };
    let d_start = draft_lines.len().saturating_sub(composer_h);
    for l in &draft_lines[d_start..] {
        lines.push(Line::from(theme.fit_exact(l, w)));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_issues_collection(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &App,
    theme: Theme,
    focused_pane: bool,
) {
    if app.issues_layout == IssuesLayout::Board {
        render_board(frame, area, app, theme, focused_pane);
        return;
    }
    let w = usize::from(area.width);
    let mut lines = Vec::new();
    let filter_label = if app.filter_query.is_empty() {
        String::new()
    } else {
        format!(" [filter: {}]", app.filter_query)
    };
    lines.push(Line::from(Span::styled(
        theme.fit_exact(&format!(" List (workflow order){filter_label}"), w),
        theme.muted(),
    )));

    let issues = app.filtered_issues();
    if issues.is_empty() {
        lines.push(Line::from(" No matching issues. Esc clears filter."));
    } else {
        // Compute a scroll window that always keeps the focused row visible (#10).
        let list_h = usize::from(area.height.saturating_sub(1)).max(1);
        let cursor = app.issue_cursor.min(issues.len().saturating_sub(1));
        let mut scroll = app.issue_scroll.min(cursor);
        if cursor >= scroll + list_h {
            scroll = cursor + 1 - list_h;
        }
        let end = (scroll + list_h).min(issues.len());
        for (idx, issue) in issues.iter().enumerate().take(end).skip(scroll) {
            let is_cursor = focused_pane && app.issue_cursor == idx;
            let is_selected = app.selected_issue_id == Some(issue.issue_id);
            let prefix = theme.focus_select_prefix(is_cursor, is_selected);
            let stage_tag = issue.stage.map_or(String::new(), |s| format!(" [s{s}]"));
            let label = format!("{} [{}]{stage_tag}", issue.title, issue.status);
            let clipped = theme.truncate_with_id(
                issue.key.as_str(),
                &label,
                w.saturating_sub(display_width(&prefix)),
            );
            lines.push(Line::from(Span::styled(
                theme.fit_exact(&format!("{prefix}{clipped}"), w),
                theme.row(is_cursor, is_selected),
            )));
        }
    }
    frame.render_widget(Paragraph::new(lines), area);
}

#[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
fn render_board(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme, focused_pane: bool) {
    let w = usize::from(area.width);
    let h = usize::from(area.height);
    if w == 0 || h == 0 {
        return;
    }

    let Some(pid) = app.active_project_id else {
        frame.render_widget(Paragraph::new(" No active project"), area);
        return;
    };
    let cols = app.workflow_columns(pid);
    if cols.is_empty() {
        frame.render_widget(Paragraph::new(" No workflow columns defined"), area);
        return;
    }

    let issues = app.filtered_issues();
    let lane_count = board_lane_count(w).min(cols.len());
    let sel_lane = app.selected_lane.min(cols.len().saturating_sub(1));
    let start_lane = if sel_lane + lane_count > cols.len() {
        cols.len().saturating_sub(lane_count)
    } else {
        sel_lane
    };
    let visible_cols = &cols[start_lane..start_lane + lane_count];

    // Header showing neighbor counts when lanes are hidden (§6.4).
    let left_count: usize = cols[..start_lane]
        .iter()
        .map(|c| issues.iter().filter(|i| i.status == c.key).count())
        .sum();
    let right_count: usize = cols[start_lane + lane_count..]
        .iter()
        .map(|c| issues.iter().filter(|i| i.status == c.key).count())
        .sum();
    let lane_summary = format!(
        "{} ({left_count}) | {} lane(s) (W={w}) | ({right_count}) {}",
        theme.left_arrow(),
        lane_count,
        theme.right_arrow(),
    );
    frame.render_widget(
        Paragraph::new(Span::styled(
            theme.fit_exact(&lane_summary, w),
            theme.muted(),
        )),
        Rect::new(area.x, area.y, area.width, 1),
    );
    if h < 2 {
        return;
    }

    let lane_h = area.height.saturating_sub(1);
    let separators = lane_count.saturating_sub(1);
    let base_lane_w = w.saturating_sub(separators) / lane_count;
    let mut x = area.x;
    for (offset, col) in visible_cols.iter().enumerate() {
        let lw = if offset + 1 == lane_count {
            (area.x + area.width).saturating_sub(x) as usize
        } else {
            base_lane_w
        };
        let lane_issues: Vec<_> = issues
            .iter()
            .filter(|i| i.status == col.key)
            .copied()
            .collect();
        let mut lines = Vec::new();
        let header = format!("{} ({})", col.key, lane_issues.len());
        let is_sel_lane = start_lane + offset == sel_lane;
        lines.push(Line::from(Span::styled(
            theme.fit_exact(&header, lw),
            if is_sel_lane {
                theme.accent()
            } else {
                theme.muted()
            },
        )));
        if lane_issues.is_empty() {
            lines.push(Line::from(theme.fit_exact("  (empty lane)", lw)));
        } else {
            // Window each lane around the focused card so focus never scrolls offscreen (#6).
            let max_cards = usize::from(lane_h.saturating_sub(1)).max(1);
            let focus_idx = app
                .selected_issue_id
                .and_then(|id| lane_issues.iter().position(|i| i.issue_id == id))
                .unwrap_or(0);
            let start = focus_idx
                .saturating_add(1)
                .saturating_sub(max_cards)
                .min(lane_issues.len().saturating_sub(max_cards));
            let end = (start + max_cards).min(lane_issues.len());
            for issue in &lane_issues[start..end] {
                let is_selected = app.selected_issue_id == Some(issue.issue_id);
                let is_cursor = focused_pane && is_selected;
                let prefix = theme.focus_select_prefix(is_cursor, is_selected);
                let text = theme.truncate_with_id(
                    issue.key.as_str(),
                    &issue.title,
                    lw.saturating_sub(display_width(&prefix)),
                );
                lines.push(Line::from(Span::styled(
                    theme.fit_exact(&format!("{prefix}{text}"), lw),
                    theme.row(is_cursor, is_selected),
                )));
            }
        }
        frame.render_widget(
            Paragraph::new(lines),
            Rect::new(x, area.y + 1, lw as u16, lane_h),
        );
        x = x.saturating_add(lw as u16);
        if offset + 1 < lane_count {
            render_vdivider(frame, Rect::new(x, area.y + 1, 1, lane_h), theme, false);
            x = x.saturating_add(1);
        }
    }
}

fn render_inspector(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let w = usize::from(area.width);
    match app.inspector.clone() {
        InspectorView::IssuesCompanion => {
            render_issues_collection(frame, area, app, theme, app.focus == FocusPane::Inspector);
        }
        InspectorView::OverviewCompanion => {
            let mut lines = vec![Line::from(Span::styled(
                theme.fit_exact(" Project Overview", w),
                theme.accent(),
            ))];
            if let Some(proj) = app.active_project() {
                lines.push(Line::from(
                    theme.fit_exact(&format!(" Name: {}", proj.name), w),
                ));
                lines.push(Line::from(
                    theme.fit_exact(&format!(" Prefix: {}", proj.key_prefix), w),
                ));
                let total = app
                    .issues
                    .values()
                    .filter(|i| i.project_id == proj.project_id)
                    .count();
                lines.push(Line::from(theme.fit_exact(&format!(" Issues: {total}"), w)));
            }
            frame.render_widget(Paragraph::new(lines), area);
        }
        InspectorView::IssueDetail { issue_id, .. } => {
            render_issue_detail(frame, area, app, theme, issue_id);
        }
        InspectorView::RunLog { run_id, .. } => {
            render_run_log(frame, area, app, theme, run_id);
        }
        InspectorView::ApprovalReview { approval_id } => {
            render_approval_review(frame, area, app, theme, approval_id);
        }
    }
}

fn render_issue_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &App,
    theme: Theme,
    issue_id: synapse::ids::IssueId,
) {
    let w = usize::from(area.width);
    let Some(issue) = app.issues.get(&issue_id) else {
        frame.render_widget(Paragraph::new(" Loading issue…"), area);
        return;
    };
    let mut lines = vec![
        Line::from(Span::styled(
            theme.fit_exact(&format!(" {} [{}]", issue.key, issue.status), w),
            theme.accent(),
        )),
        Line::from(theme.fit_exact(&format!(" {}", issue.title), w)),
        Line::from(theme.fit_exact(
            &format!(" rev:{} priority:{:?}", issue.revision, issue.priority),
            w,
        )),
    ];
    if let Some(stage) = issue.stage {
        lines.push(Line::from(theme.fit_exact(&format!(" Stage: {stage}"), w)));
    }
    lines.push(Line::from(Span::styled(
        theme.divider_row(w, &[]),
        theme.divider(false),
    )));
    for l in wrap_lines(&issue.description, w.saturating_sub(2)) {
        lines.push(Line::from(format!(" {l}")));
    }

    let comments = app
        .comments_by_issue
        .get(&issue_id)
        .map_or(&[][..], Vec::as_slice);
    lines.push(Line::from(Span::styled(
        theme.fit_exact(&format!(" Comments ({}) [e:reply]", comments.len()), w),
        theme.muted(),
    )));
    for c in comments.iter().rev().take(6).rev() {
        let who = App::format_origin(&c.origin);
        for l in wrap_lines(&format!("{who}: {}", c.body), w.saturating_sub(2)) {
            lines.push(Line::from(format!(" {l}")));
        }
    }

    let runs = app.runs_by_issue.get(&issue_id);
    let run_count = runs.map_or(0, std::collections::BTreeMap::len);
    lines.push(Line::from(Span::styled(
        theme.fit_exact(&format!(" Runs ({run_count}) [l:log]"), w),
        theme.muted(),
    )));
    if let Some(map) = runs {
        for r in map.values().rev().take(3) {
            let tag = match r.state {
                RunState::Running => "[RUNNING]",
                RunState::Queued => "[QUEUED]",
                RunState::Succeeded => "[SUCCEEDED]",
                RunState::Failed => "[FAILED]",
                RunState::Cancelled => "[CANCELLED]",
            };
            lines.push(Line::from(
                theme.fit_exact(&format!(" {tag} seq:{}", r.latest_run_seq), w),
            ));
        }
    }

    let handoffs: Vec<_> = app
        .handoffs
        .values()
        .filter(|h| h.issue_id == issue_id)
        .collect();
    if handoffs.is_empty() {
        lines.push(Line::from(Span::styled(
            theme.fit_exact(" [m:move p:handoff Esc:back]", w),
            theme.muted(),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            theme.fit_exact(" Handoffs [p:new a:accept]", w),
            theme.muted(),
        )));
        for h in handoffs {
            lines.push(Line::from(
                theme.fit_exact(&format!(" {:?} -> {}", h.status, h.to.as_str()), w),
            ));
        }
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_run_log(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &App,
    theme: Theme,
    run_id: synapse::ids::RunId,
) {
    let w = usize::from(area.width);
    let h = usize::from(area.height);
    let Some(log) = app.run_logs.get(&run_id) else {
        frame.render_widget(Paragraph::new(" Waiting for run log…"), area);
        return;
    };
    let status = if log.follow {
        format!("[FOLLOW] cap:{} peak:{}", log.max_lines, log.peak_buffered)
    } else {
        format!("[PAUSED +{} new] f:resume", log.new_events_while_paused)
    };
    let mut lines = vec![Line::from(Span::styled(
        theme.fit_exact(&format!(" {status}"), w),
        if log.follow {
            theme.success()
        } else {
            theme.warning()
        },
    ))];
    if log.unavailable_count() > 0 {
        lines.push(Line::from(Span::styled(
            theme.fit_exact(
                &format!(" -- {} events unavailable --", log.unavailable_count()),
                w,
            ),
            theme.danger(),
        )));
    }
    let body_h = h.saturating_sub(lines.len());
    for entry in log.visible_entries(body_h) {
        lines.push(Line::from(theme.fit_exact(&entry, w)));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

#[allow(clippy::too_many_lines)]
fn render_approval_review(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &App,
    theme: Theme,
    approval_id: synapse::ids::ApprovalId,
) {
    let w = usize::from(area.width);
    let Some(a) = app.approvals.get(&approval_id) else {
        frame.render_widget(Paragraph::new(" Approval not found"), area);
        return;
    };
    let expired = App::is_approval_expired(a);
    let lock = app.approval_locks.get(&approval_id);
    let h = usize::from(area.height);

    // Reserve footer rows so controls/confirmation are ALWAYS visible even at 60x16 (#3).
    let mut footer: Vec<Line<'static>> = Vec::new();
    if expired {
        footer.push(Line::from(Span::styled(
            theme.fit_exact(" [EXPIRED] read-only", w),
            theme.danger(),
        )));
    }
    if let Some(lock) = lock
        && (lock.in_flight || lock.unknown_outcome)
    {
        footer.push(Line::from(Span::styled(
            theme.fit_exact(
                &format!(
                    " [LOCKED] {}",
                    lock.message.as_deref().unwrap_or("reconciling")
                ),
                w,
            ),
            theme.warning(),
        )));
    }
    if let Some(review) = &app.approval_review {
        if let Some(stale) = &review.stale_reason {
            footer.push(Line::from(Span::styled(
                theme.fit_exact(&format!(" [STALE] {stale}"), w),
                theme.danger(),
            )));
        }
        footer.push(Line::from(Span::styled(
            theme.divider_row(w, &[]),
            theme.divider(false),
        )));
        if let Some((decision, cfocus)) = review.confirm {
            let back = if cfocus == ConfirmFocus::Back {
                ">[Back]"
            } else {
                " [Back]"
            };
            let ok = if cfocus == ConfirmFocus::Confirm {
                format!(">[Confirm {decision:?}]")
            } else {
                format!(" [Confirm {decision:?}]")
            };
            footer.push(Line::from(Span::styled(
                theme.fit_exact(&format!(" Confirm {decision:?}?"), w),
                theme.warning(),
            )));
            footer.push(Line::from(Span::styled(
                theme.fit_exact(&format!(" {back}   {ok}"), w),
                theme.accent(),
            )));
        } else {
            let defer = if review.focus == ApprovalFocus::Defer {
                ">[Defer]"
            } else {
                " [Defer]"
            };
            let appr = if review.focus == ApprovalFocus::Approve {
                ">[Approve]"
            } else {
                " [Approve]"
            };
            let deny = if review.focus == ApprovalFocus::Deny {
                ">[Deny]"
            } else {
                " [Deny]"
            };
            footer.push(Line::from(
                theme.fit_exact(&format!(" {defer}  {appr}  {deny}"), w),
            ));
        }
    }

    let header_lines = vec![
        Line::from(Span::styled(
            theme.fit_exact(" APPROVAL REVIEW (human-only)", w),
            theme.warning(),
        )),
        Line::from(theme.fit_exact(&format!(" Action: {}", a.requested_action), w)),
        Line::from(theme.fit_exact(&format!(" Requester: {}", a.requester.as_str()), w)),
        Line::from(theme.fit_exact(&format!(" Host: {}", &a.host_id.to_string()[..8]), w)),
        Line::from(theme.fit_exact(&format!(" Scope: {}", a.scope), w)),
        Line::from(theme.fit_exact(&format!(" Rev: {}  State: {:?}", a.revision, a.state), w)),
        Line::from(theme.fit_exact(&format!(" Expires: {}", a.expires_at.as_str()), w)),
    ];
    let body_budget = h.saturating_sub(footer.len());
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(h);
    for hl in header_lines {
        if lines.len() >= body_budget {
            break;
        }
        lines.push(hl);
    }
    if lines.len() < body_budget {
        let impact_rows = body_budget.saturating_sub(lines.len());
        let wrapped = wrap_lines(&format!("Impact: {}", a.consequences), w.saturating_sub(2));
        let scroll = app.approval_review.as_ref().map_or(0, |r| r.impact_scroll);
        if wrapped.len() > impact_rows && impact_rows >= 2 {
            let show_rows = impact_rows - 1;
            let max_scroll = wrapped.len().saturating_sub(show_rows);
            let start = scroll.min(max_scroll);
            for l in wrapped.into_iter().skip(start).take(show_rows) {
                lines.push(Line::from(format!(" {l}")));
            }
            let more = if start < max_scroll {
                " [PgUp/PgDn: more impact below]"
            } else {
                " [end of impact · PgUp: scroll up]"
            };
            lines.push(Line::from(Span::styled(
                theme.fit_exact(more, w),
                theme.muted(),
            )));
        } else {
            let max_scroll = wrapped.len().saturating_sub(impact_rows);
            let start = scroll.min(max_scroll);
            for l in wrapped.into_iter().skip(start).take(impact_rows) {
                lines.push(Line::from(format!(" {l}")));
            }
        }
    }
    lines.extend(footer);
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_projects_list(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let w = usize::from(area.width);
    let mut lines = vec![Line::from(Span::styled(
        theme.fit_exact(" All Projects (Enter: open Chat-first split)", w),
        theme.muted(),
    ))];
    for (idx, proj) in app.projects.iter().enumerate() {
        let focused = app.focus == FocusPane::Main && app.projects_cursor == idx;
        let selected = app.active_project_id == Some(proj.project_id);
        let prefix = theme.focus_select_prefix(focused, selected);
        let text = format!("{prefix}{} - {}", proj.key_prefix, proj.name);
        lines.push(Line::from(Span::styled(
            theme.fit_exact(&text, w),
            theme.row(focused, selected),
        )));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_docs(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let w = usize::from(area.width);
    let mut lines = vec![Line::from(Span::styled(
        theme.fit_exact(" Docs / Vaults (EngramDocGateway) [r:refresh]", w),
        theme.muted(),
    ))];
    if let Some(unavail) = &app.docs_unavailable {
        lines.push(Line::from(Span::styled(
            theme.fit_exact(&format!(" [UNAVAILABLE] {unavail}"), w),
            theme.warning(),
        )));
    } else if app.docs.is_empty() && app.doc_mounts.is_empty() {
        lines.push(Line::from(" No mounts or docs visible"));
    } else {
        for m in &app.doc_mounts {
            lines.push(Line::from(theme.fit_exact(&format!(" [MOUNT] {m}"), w)));
        }
        for (idx, d) in app.docs.iter().enumerate() {
            let focused = app.focus == FocusPane::Main && app.docs_cursor == idx;
            let prefix = theme.focus_select_prefix(focused, false);
            lines.push(Line::from(Span::styled(
                theme.fit_exact(&format!("{prefix}{} (rev:{})", d.title, d.revision), w),
                theme.row(focused, false),
            )));
        }
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_agents_squads(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let w = usize::from(area.width);
    let mut lines = vec![Line::from(Span::styled(
        theme.fit_exact(" Agents & Squads", w),
        theme.muted(),
    ))];
    for (idx, bot) in app.bots.values().enumerate() {
        let focused = app.focus == FocusPane::Main && app.agents_cursor == idx;
        let avail = match bot.presence {
            Presence::Online | Presence::Idle => "[ONLINE]",
            Presence::Busy => "[ONLINE] [WORKING]",
            Presence::Offline => "[OFFLINE]",
            Presence::Unknown => "[UNKNOWN]",
        };
        let prefix = theme.focus_select_prefix(focused, false);
        lines.push(Line::from(Span::styled(
            theme.fit_exact(&format!("{prefix}{} {avail}", bot.address.as_str()), w),
            theme.row(focused, false),
        )));
    }
    for sq in &app.squads {
        lines.push(Line::from(theme.fit_exact(
            &format!(
                " [SQUAD] {} ({:?}, {} members)",
                sq.name,
                sq.mode,
                sq.member_bot_ids.len()
            ),
            w,
        )));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_autopilot(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let w = usize::from(area.width);
    let mut lines = vec![Line::from(Span::styled(
        theme.fit_exact(" Autopilot Schedules", w),
        theme.muted(),
    ))];
    if app.autopilots.is_empty() {
        lines.push(Line::from(" No autopilots configured"));
    } else {
        for (idx, ap) in app.autopilots.iter().enumerate() {
            let focused = app.focus == FocusPane::Main && app.autopilot_cursor == idx;
            let prefix = theme.focus_select_prefix(focused, ap.enabled);
            lines.push(Line::from(Span::styled(
                theme.fit_exact(&format!("{prefix}{} [{}]", ap.name, ap.trigger), w),
                theme.row(focused, ap.enabled),
            )));
        }
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_settings(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let w = usize::from(area.width);
    let lines = vec![
        Line::from(Span::styled(
            theme.fit_exact(" Settings / Infrastructure", w),
            theme.accent(),
        )),
        Line::from(theme.fit_exact(&format!(" Endpoint: {}", app.endpoint_label), w)),
        Line::from(theme.fit_exact(&format!(" Transport: {}", app.transport_label), w)),
        Line::from(theme.fit_exact(&format!(" Connection: {}", app.conn.short_label()), w)),
        Line::from(theme.fit_exact(&format!(" Account: {}", app.account_id), w)),
        Line::from(theme.fit_exact(
            &format!(" Capabilities: {}", app.negotiated_capabilities.len()),
            w,
        )),
        Line::from(theme.fit_exact(&format!(" Max log lines: {}", app.max_log_lines), w)),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

#[allow(clippy::too_many_lines)]
fn render_modal(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme, modal: &ModalOverlay) {
    let mw = area.width.saturating_sub(6).clamp(24, 68);
    let mh = area.height.saturating_sub(4).clamp(6, 18);
    let mx = area.x + (area.width.saturating_sub(mw)) / 2;
    let my = area.y + (area.height.saturating_sub(mh)) / 2;
    let rect = Rect::new(mx, my, mw, mh);
    frame.render_widget(Clear, rect);

    let inner_w = usize::from(mw.saturating_sub(2));
    let (title, lines) = match modal {
        ModalOverlay::Help => (
            " Key Help (?) ",
            vec![
                Line::from(" :  Command / Quick Jump"),
                Line::from(" g  Go chord (i/a/c/d/m/t/p/s/u/,)"),
                Line::from(" Tab / Shift-Tab  Switch pane"),
                Line::from(" v  Toggle List <-> Board"),
                Line::from(" m  Move issue (transition preview)"),
                Line::from(" c  Create issue"),
                Line::from(" e  Compose reply (Enter=newline, Ctrl-G=send)"),
                Line::from(" f  Resume run log follow"),
                Line::from(" i  Toggle inspector"),
                Line::from(" Esc  Back / close layer   q  Quit"),
            ],
        ),
        ModalOverlay::GoChord => (
            " Go to… ",
            vec![
                Line::from(" i Inbox   a Approvals   c Chat   d Docs"),
                Line::from(" m My Issues   t All Issues   p Projects"),
                Line::from(" s Agents/Squads   u Autopilot   , Settings"),
            ],
        ),
        ModalOverlay::Palette { query, cursor, .. } => {
            let entries = app.palette_entries(query);
            let mut lns = vec![Line::from(Span::styled(
                theme.fit_exact(&format!(" > {query}_"), inner_w),
                theme.accent(),
            ))];
            for (idx, e) in entries
                .iter()
                .take(usize::from(mh.saturating_sub(4)))
                .enumerate()
            {
                let sel = idx == *cursor;
                let prefix = if sel { "> " } else { "  " };
                let row = format!(
                    "{prefix}[{}] {} - {} ({})",
                    e.kind, e.id_prefix, e.title, e.provenance
                );
                lns.push(Line::from(Span::styled(
                    theme.fit_exact(&row, inner_w),
                    theme.row(sel, false),
                )));
            }
            (" Quick Jump (:) ", lns)
        }
        ModalOverlay::Move(m) => {
            let mut lns = vec![Line::from(
                " Select target status (Enter: move, Esc: cancel):",
            )];
            for (idx, col) in m.targets.iter().enumerate() {
                let sel = idx == m.cursor;
                let warn = if col.starts_run_on_enter {
                    " [STARTS RUN]"
                } else {
                    ""
                };
                let row = format!("{}{}{warn}", if sel { "> " } else { "  " }, col.key);
                lns.push(Line::from(Span::styled(
                    theme.fit_exact(&row, inner_w),
                    theme.row(sel, false),
                )));
            }
            if let Some(prev) = &m.preview
                && prev.starts_run
            {
                lns.push(Line::from(Span::styled(
                    theme.fit_exact(
                        " WARNING: Move starts a run. Enter again confirms.",
                        inner_w,
                    ),
                    theme.warning(),
                )));
            }
            if m.focus_confirm {
                lns.push(Line::from(Span::styled(
                    theme.fit_exact(
                        " Press Enter to CONFIRM or Esc to cancel (0 dispatches)",
                        inner_w,
                    ),
                    theme.danger(),
                )));
            }
            (" Move Issue (m) ", lns)
        }
        ModalOverlay::CreateIssue(m) => {
            let mut lns = vec![
                Line::from(format!(
                    " {} Title: {}",
                    if m.active_field == 0 { ">" } else { " " },
                    m.title
                )),
                Line::from(format!(
                    " {} Desc:  {}",
                    if m.active_field == 1 { ">" } else { " " },
                    m.description
                )),
                Line::from(format!(
                    " {} Prio:  {:?} (<-/->)",
                    if m.active_field == 2 { ">" } else { " " },
                    m.priority
                )),
                Line::from(" Tab:field  Ctrl-G:save  Esc:cancel"),
            ];
            if let Some(err) = &m.error {
                lns.push(Line::from(Span::styled(err.clone(), theme.danger())));
            }
            (" Create Issue (c) ", lns)
        }
        ModalOverlay::CommentCompose { text, error, .. } => {
            let mut lns = vec![Line::from(" Enter:newline  Ctrl-G:send  Esc:cancel")];
            for l in wrap_lines(text, inner_w) {
                lns.push(Line::from(format!(" {l}")));
            }
            if let Some(err) = error {
                lns.push(Line::from(Span::styled(err.clone(), theme.danger())));
            }
            (" Reply Comment ", lns)
        }
        ModalOverlay::CreateHandoff(m) => {
            let mut lns = vec![
                Line::from(format!(
                    " {} To:  {}",
                    if m.active_field == 0 { ">" } else { " " },
                    m.to_address
                )),
                Line::from(format!(
                    " {} Dir: {:?} (<-/->)",
                    if m.active_field == 1 { ">" } else { " " },
                    m.direction
                )),
                Line::from(" Tab:field  Ctrl-G:create  Esc:cancel"),
            ];
            if let Some(err) = &m.error {
                lns.push(Line::from(Span::styled(err.clone(), theme.danger())));
            }
            (" Peer Handoff (p) ", lns)
        }
    };

    let border_style = Borders::ALL;
    let block = Block::default().borders(border_style).title(title);
    frame.render_widget(Paragraph::new(lines).block(block), rect);
}
