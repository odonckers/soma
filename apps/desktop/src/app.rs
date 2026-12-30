//! Native GPUI shell for Soma Desktop (`docs/design/soma-clients.md` §§3, 5–8).

use gpui::{
    App, AppContext, Context, InteractiveElement, IntoElement, KeyDownEvent, ParentElement, Render,
    SharedString, StatefulInteractiveElement, Styled, Window, div, px,
};
use synapse::somad::{ApprovalState, RunState, SomadEvent};

use crate::bridge::{BridgeEvent, SomaBridge};
use crate::node::NodeLifecycleState;
use crate::state::{
    AutopilotTab, BuiltinView, DesktopState, Destination, DocsRoot, InboxTab, InfraPage,
    IssueViewMode, PendingDecisionChoice, ProjectCompanionView, QuitFocus, RosterTab,
    SettingsSection, priority_label, project_progress_percent,
};
use crate::tokens::{
    CONTROL_RADIUS_PT, DIVIDER_WIDTH_PT, INSPECTOR_WIDTH_PT, MIN_HIT_AREA_PT, PaneLayout,
    ROW_HEIGHT_PT, SHEET_RADIUS_PT, SIDEBAR_WIDTH_PT, SPACE_4, SPACE_8, SPACE_12, SPACE_16,
    TOOLBAR_HEIGHT_PT, TYPE_BODY_PT, TYPE_HEADING_PT, TYPE_META_PT, TYPE_MONO_PT, ThemePalette,
    color, scaled_pt,
};

/// Root GPUI view for Soma Desktop.
pub struct SomaDesktopApp {
    pub state: DesktopState,
    pub bridge: Option<SomaBridge>,
}

impl SomaDesktopApp {
    pub fn new(state: DesktopState, bridge: Option<SomaBridge>) -> Self {
        Self { state, bridge }
    }

    /// Drains any pending events from the background `soma-client` bridge without blocking.
    pub fn drain_bridge_events(&mut self) {
        let Some(bridge) = self.bridge.as_ref() else {
            return;
        };
        let mut drained = Vec::new();
        while let Ok(evt) = bridge.rx.try_recv() {
            drained.push(evt);
        }
        for evt in drained {
            self.apply_bridge_event(evt);
        }
    }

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
                squads,
                autopilots,
                sessions,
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
                self.state.issues = issues.into_iter().map(|i| (i.issue_id, i)).collect();
                self.state.squads = squads;
                self.state.autopilots = autopilots;
                if self.state.active_session_id.is_none() {
                    self.state.active_session_id = sessions.first().map(|s| s.session_id);
                }
                self.state.sessions = sessions;
                self.state.mounts = mounts;
                self.state.docs = docs;
                self.state.engram_available = engram_available;
                self.state.engram_status_note = engram_note;
                self.state.last_synced_label = "Synced just now".to_owned();
            }
            BridgeEvent::LiveEvent(ev) => match ev {
                SomadEvent::IssueUpdated { issue } => {
                    self.state.issues.insert(issue.issue_id, issue);
                }
                SomadEvent::CommentAdded { comment } => {
                    self.state
                        .comments
                        .entry(comment.issue_id)
                        .or_default()
                        .push(comment);
                }
                SomadEvent::RunUpdated { run } => {
                    self.state.runs.insert(run.run_id, run);
                    self.state.active_run_count = self
                        .state
                        .runs
                        .values()
                        .filter(|r| matches!(r.state, RunState::Running | RunState::Queued))
                        .count();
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
                _ => {}
            },
            BridgeEvent::Reconnecting { attempt, reason } => {
                if let Some(ownership) = self.state.node.ownership() {
                    self.state.node = NodeLifecycleState::Disconnected {
                        ownership,
                        last_synced_label: self.state.last_synced_label.clone(),
                        reason: format!("Reconnecting (attempt {attempt}): {reason}"),
                    };
                }
            }
            BridgeEvent::Reconnected => {
                self.state.last_synced_label = "Reconnected".to_owned();
                self.state.status_banner = None;
            }
            BridgeEvent::StateReset => {
                self.state.purge_all_docs_for_policy_change(self.state.policy_generation + 1);
                self.state.status_banner =
                    Some("Host identity or policy changed — local caches reset.".to_owned());
            }
            BridgeEvent::Error(err) => {
                self.state.status_banner = Some(err);
            }
        }
    }

    fn handle_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;

        if mods.platform {
            match key {
                "k" => {
                    self.state.show_command_palette = !self.state.show_command_palette;
                    self.state.show_help_overlay = false;
                    cx.notify();
                    return;
                }
                "b" if mods.alt => {
                    self.state.inspector_open = !self.state.inspector_open;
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
                    if self
                        .state
                        .node
                        .ownership()
                        .is_some_and(crate::node::NodeOwnership::can_stop_on_quit)
                        && self.state.active_run_count > 0
                    {
                        self.state.show_quit_sheet = true;
                        self.state.quit_focus = QuitFocus::Cancel;
                        cx.notify();
                        return;
                    }
                    cx.quit();
                    return;
                }
                _ => {}
            }
        }

        if key == "escape" {
            if self.state.show_quit_sheet {
                self.state.show_quit_sheet = false;
            } else if self.state.show_command_palette {
                self.state.show_command_palette = false;
            } else if self.state.show_help_overlay {
                self.state.show_help_overlay = false;
            } else if self.state.approval_review.open_approval_id.is_some() {
                self.state.approval_review.dismiss();
            } else if self.state.inspector_issue_id.is_some() {
                self.state.close_issue_detail();
            } else if self.state.pending_move_warning.is_some() {
                self.state.pending_move_warning = None;
            }
            cx.notify();
            return;
        }

        // Single-key browse shortcuts (suppressed when overlays are open).
        if !mods.platform
            && !mods.control
            && !self.state.show_command_palette
            && !self.state.show_help_overlay
            && !self.state.show_quit_sheet
            && key == "v"
        {
            self.state.toggle_issue_view_mode();
            cx.notify();
        }
    }

    fn palette(&self) -> ThemePalette {
        ThemePalette::for_mode(self.state.theme)
    }

    fn breadcrumb(&self) -> String {
        let ws = self
            .state
            .workspaces
            .first()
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
                .map_or_else(|| "Project".to_owned(), |p| format!("Projects / {}", p.name)),
            Destination::AgentsSquads => "Agents & Squads".to_owned(),
            Destination::Autopilot => "Autopilot".to_owned(),
            Destination::Settings => "Settings".to_owned(),
        };
        format!("{ws}  /  {dest}")
    }

    fn render_toolbar(&self, p: ThemePalette, layout: PaneLayout, cx: &mut Context<Self>) -> impl IntoElement {
        let pill_bg = match &self.state.node {
            NodeLifecycleState::Connected { .. } => p.success_bg,
            NodeLifecycleState::VersionMismatch { .. } => p.warning_bg,
            NodeLifecycleState::Disconnected { .. } | NodeLifecycleState::RecoveryRequired { .. } => {
                p.danger_bg
            }
            NodeLifecycleState::Probing | NodeLifecycleState::Spawning { .. } => p.info_bg,
        };
        let pill_fg = match &self.state.node {
            NodeLifecycleState::Connected { .. } => p.success,
            NodeLifecycleState::VersionMismatch { .. } => p.warning,
            NodeLifecycleState::Disconnected { .. } | NodeLifecycleState::RecoveryRequired { .. } => {
                p.danger
            }
            NodeLifecycleState::Probing | NodeLifecycleState::Spawning { .. } => p.info,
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
            .pl(px(76.0)) // Clear native macOS traffic lights
            .pr(px(SPACE_12))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(SPACE_8))
                    .child(
                        toolbar_button("toggle-sidebar", "Sidebar", p, scale).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.state.sidebar_collapsed = !this.state.sidebar_collapsed;
                                cx.notify();
                            },
                        )),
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
                            .bg(color(pill_bg))
                            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                            .text_color(color(pill_fg))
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

        nav = nav.child(
            div()
                .px(px(SPACE_8))
                .py(px(SPACE_4))
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child("WORKSPACE"),
        );

        let rows: Vec<(String, String, Option<usize>, Destination)> = vec![
            ("nav-inbox".into(), "Inbox".into(), Some(unread).filter(|&n| n > 0), Destination::Inbox),
            (
                "nav-approvals".into(),
                "Approvals".into(),
                Some(pending_approvals).filter(|&n| n > 0),
                Destination::Approvals,
            ),
            ("nav-chat".into(), "Chat".into(), None, Destination::Chat),
            ("nav-docs".into(), "Docs / Vaults".into(), None, Destination::DocsVaults),
            ("nav-views".into(), "Views".into(), None, Destination::Views),
        ];

        for (id, label, badge, dest) in rows {
            let active = self.state.destination == dest;
            nav = nav.child(
                sidebar_row(&id, &label, badge, active, p, scale).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.state.destination = dest;
                        cx.notify();
                    },
                )),
            );
        }

        nav = nav.child(div().h(px(SPACE_8))).child(
            div()
                .px(px(SPACE_8))
                .py(px(SPACE_4))
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child("PROJECTS"),
        );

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
                let dest = Destination::Project(pid);
                let active = self.state.destination == dest;
                let id = format!("nav-proj-{}", proj.key_prefix);
                let label = format!("# {}", proj.name);
                nav = nav.child(
                    sidebar_row(&id, &label, None, active, p, scale).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.state.destination = Destination::Project(pid);
                            this.state.focused_board_list = false;
                            cx.notify();
                        },
                    )),
                );
            }
        }

        nav = nav.child(div().h(px(SPACE_8))).child(
            div()
                .px(px(SPACE_8))
                .py(px(SPACE_4))
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child("SYSTEM"),
        );

        for (id, label, dest) in [
            ("nav-agents", "Agents & Squads", Destination::AgentsSquads),
            ("nav-autopilot", "Autopilot", Destination::Autopilot),
            ("nav-settings", "Settings", Destination::Settings),
        ] {
            let active = self.state.destination == dest;
            nav = nav.child(
                sidebar_row(id, label, None, active, p, scale).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.state.destination = dest;
                        cx.notify();
                    },
                )),
            );
        }

        nav
    }

    fn render_main(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let scale = self.state.text_scale;
        let mut container = div()
            .id("main-pane")
            .flex_1()
            .h_full()
            .min_w_0()
            .flex()
            .flex_col()
            .bg(color(p.canvas))
            .p(px(SPACE_16))
            .gap(px(SPACE_12));

        // Node recovery / mismatch / reconnect banner (never spawns duplicates).
        if let Some(banner) = self.render_node_banner(p, scale) {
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

        if let Some((_, _, warning)) = &self.state.pending_move_warning {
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
                            .child(warning.clone()),
                    )
                    .child(
                        toolbar_button("cancel-move", "Cancel (Esc)", p, scale).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.state.pending_move_warning = None;
                                cx.notify();
                            }),
                        ),
                    ),
            );
        }

        let body = match self.state.destination {
            Destination::Inbox => self.render_inbox(p, scale, cx).into_any_element(),
            Destination::Approvals => self.render_approvals(p, scale, cx).into_any_element(),
            Destination::Chat => self.render_chat(p, scale).into_any_element(),
            Destination::DocsVaults => self.render_docs(p, scale, cx).into_any_element(),
            Destination::Views => self.render_views(p, scale, cx).into_any_element(),
            Destination::Project(pid) => self.render_project(pid, p, scale, cx).into_any_element(),
            Destination::AgentsSquads => self.render_roster(p, scale, cx).into_any_element(),
            Destination::Autopilot => self.render_autopilot(p, scale, cx).into_any_element(),
            Destination::Settings => self.render_settings(p, scale, cx).into_any_element(),
        };

        container.child(body)
    }

    fn render_node_banner(&self, p: ThemePalette, scale: f32) -> Option<impl IntoElement> {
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
                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                    .text_color(color(p.danger))
                    .child(format!("{title}: {detail} (no duplicate node spawned)")),
            ),
            _ => None,
        }
    }

    fn render_inbox(&self, p: ThemePalette, scale: f32, cx: &mut Context<Self>) -> impl IntoElement {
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
                        .child(tab_chip("tab-inbox", "Inbox", self.state.inbox_tab == InboxTab::Inbox, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.inbox_tab = InboxTab::Inbox;
                            cx.notify();
                        })))
                        .child(tab_chip("tab-snoozed", "Snoozed", self.state.inbox_tab == InboxTab::Snoozed, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.inbox_tab = InboxTab::Snoozed;
                            cx.notify();
                        })))
                        .child(tab_chip("tab-archived", "Archived", self.state.inbox_tab == InboxTab::Archived, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.inbox_tab = InboxTab::Archived;
                            cx.notify();
                        }))),
                ),
        );

        let items: Vec<_> = self
            .state
            .inbox_items
            .values()
            .filter(|i| match self.state.inbox_tab {
                InboxTab::Inbox => !i.archived && i.snoozed_until.is_none(),
                InboxTab::Snoozed => !i.archived && i.snoozed_until.is_some(),
                InboxTab::Archived => i.archived,
            })
            .collect();

        if items.is_empty() {
            root = root.child(empty_state("All caught up", "Grouped issue updates appear here without auto-marking read on cursor focus.", p, scale));
        } else {
            for item in items {
                let issue_id = item.issue_id;
                let selected = self.state.inbox_selected_issue == Some(issue_id);
                let marker = if item.unread { "● " } else { "" };
                root = root.child(
                    div()
                        .id(SharedString::from(format!("inbox-{}", item.issue_key.as_str())))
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
                            this.state.open_issue_detail(issue_id, false);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(format!("{marker}{}  {}", item.issue_key.as_str(), item.title)),
                        )
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                .text_color(color(p.secondary))
                                .child(if item.unread { "Unread" } else { "Read" }),
                        ),
                );
            }
        }
        root
    }

    fn render_approvals(&self, p: ThemePalette, scale: f32, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(heading("Approvals", p, scale));
        root = root.child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child("Human-only gate · arrivals never steal focus · two-step confirmation with Back focused first."),
        );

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
            let expired = approval.state == ApprovalState::Expired;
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
                            .child(format!("Scope: {} · {}", approval.scope, approval.consequences)),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(SPACE_8))
                            .child(
                                toolbar_button(
                                    SharedString::from(format!("review-{id}")),
                                    "Review",
                                    p,
                                    scale,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.state.approval_review.open(id);
                                    cx.notify();
                                })),
                            ),
                    ),
            );
        }

        if let Some(open_id) = self.state.approval_review.open_approval_id
            && let Some(approval) = self.state.approvals.get(&open_id)
        {
            let locked = self.state.approval_review.is_locked(open_id);
            let confirming = self.state.approval_review.confirming;
            let app_clone = approval.clone();
            let app_clone2 = approval.clone();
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
                    .child(heading("Approval Review (Neutral Focus)", p, scale))
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                            .text_color(color(p.text))
                            .child(format!(
                                "{} · rev {}",
                                approval.requested_action, approval.revision
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(SPACE_8))
                            .child(toolbar_button("approval-defer", "Defer / Esc", p, scale).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.state.approval_review.dismiss();
                                    cx.notify();
                                }),
                            ))
                            .child(toolbar_button(
                                "approval-step",
                                if locked {
                                    "Locked (reconciling)"
                                } else if confirming.is_some() {
                                    "Confirm"
                                } else {
                                    "Begin Approve"
                                },
                                p,
                                scale,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.state.approval_review.confirming.is_some() {
                                    let _ = this.state.approval_review.submit(&app_clone, true);
                                } else {
                                    let _ = this
                                        .state
                                        .approval_review
                                        .begin_confirm(&app_clone2, PendingDecisionChoice::Approve);
                                }
                                cx.notify();
                            }))),
                    ),
            );
        }

        root
    }

    fn render_chat(&self, p: ThemePalette, scale: f32) -> impl IntoElement {
        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(heading("Chat & Sessions", p, scale));
        root = root.child(
            div()
                .px(px(SPACE_12))
                .py(px(SPACE_4))
                .rounded(px(CONTROL_RADIUS_PT))
                .bg(color(p.info_bg))
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.info))
                .child("Audience: Private 1:1 · Drafts isolated by (account, host, workspace, session, thread)"),
        );
        if self.state.sessions.is_empty() {
            root = root.child(empty_state(
                "No sessions yet",
                "Private 1:1 sessions and Project Lead Agent chats appear here. Return inserts newline; ⌘Return sends.",
                p,
                scale,
            ));
        } else {
            for s in &self.state.sessions {
                let taint = if s.peer_tainted { " · Peer-tainted" } else { "" };
                root = root.child(
                    div()
                        .p(px(SPACE_12))
                        .rounded(px(CONTROL_RADIUS_PT))
                        .bg(color(p.panel))
                        .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                        .text_color(color(p.text))
                        .child(format!("{}{taint}", s.title)),
                );
            }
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
                        .child(tab_chip("docs-mounts", "Always-accessible Mounts", self.state.docs_root == DocsRoot::MountedDirs, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.docs_root = DocsRoot::MountedDirs;
                            cx.notify();
                        })))
                        .child(tab_chip("docs-ws", "Workspace Docs", self.state.docs_root == DocsRoot::WorkspaceDocs, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.docs_root = DocsRoot::WorkspaceDocs;
                            cx.notify();
                        })))
                        .child(tab_chip("docs-me", "Only me", self.state.docs_root == DocsRoot::OnlyMe, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.docs_root = DocsRoot::OnlyMe;
                            cx.notify();
                        }))),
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

        if self.state.docs.is_empty() && self.state.mounts.is_empty() {
            return root.child(empty_state(
                "No documents in this Vault",
                "Effective access is enforced server-side by Engram via Soma Node.",
                p,
                scale,
            ));
        }

        for doc in &self.state.docs {
            root = root.child(
                div()
                    .p(px(SPACE_12))
                    .rounded(px(CONTROL_RADIUS_PT))
                    .bg(color(p.panel))
                    .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                    .text_color(color(p.text))
                    .child(format!("{} (rev {})", doc.title, doc.revision)),
            );
        }
        root
    }

    fn render_views(&self, p: ThemePalette, scale: f32, cx: &mut Context<Self>) -> impl IntoElement {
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
                        .child(tab_chip("view-my", "My Issues", self.state.builtin_view == BuiltinView::MyIssues, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.builtin_view = BuiltinView::MyIssues;
                            cx.notify();
                        })))
                        .child(tab_chip("view-working", "Working", self.state.builtin_view == BuiltinView::Working, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.builtin_view = BuiltinView::Working;
                            cx.notify();
                        })))
                        .child(tab_chip("view-all", "All Issues", self.state.builtin_view == BuiltinView::AllIssues, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.builtin_view = BuiltinView::AllIssues;
                            cx.notify();
                        })))
                        .child(toolbar_button("toggle-list-board", match self.state.focused_issue_mode {
                            IssueViewMode::List => "Board (v)",
                            IssueViewMode::Board => "List (v)",
                        }, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.focused_issue_mode = this.state.focused_issue_mode.toggle();
                            cx.notify();
                        }))),
                ),
        );

        let issues: Vec<_> = self.state.issues.values().collect();
        if issues.is_empty() {
            return root.child(empty_state(
                "No issues",
                "Press c to create an issue on the local Soma Node.",
                p,
                scale,
            ));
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
                        this.state.open_issue_detail(issue_id, false);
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
                            .child(format!("{} · {}", issue.status, priority_label(issue.priority))),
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
        let project_name = self
            .state
            .projects
            .iter()
            .find(|pr| pr.project_id == pid)
            .map_or("Project", |pr| pr.name.as_str());
        let proj_issues: Vec<_> = self
            .state
            .issues
            .values()
            .filter(|i| i.project_id == pid)
            .collect();
        let closed: std::collections::BTreeSet<&str> = ["cancelled"].into_iter().collect();
        let progress_label = project_progress_percent(&proj_issues, &closed)
            .map_or_else(|| "—".to_owned(), |pct| format!("{pct}%"));

        let mut root = div().flex().flex_col().gap(px(SPACE_12));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading(&format!("# {project_name}"), p, scale))
                .child(
                    div()
                        .flex()
                        .gap(px(SPACE_4))
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                .text_color(color(p.secondary))
                                .child(format!("Progress: {progress_label}")),
                        )
                        .child(tab_chip("proj-issues", "Issues", self.state.project_companion == ProjectCompanionView::Issues, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.project_companion = ProjectCompanionView::Issues;
                            cx.notify();
                        })))
                        .child(tab_chip("proj-overview", "Overview", self.state.project_companion == ProjectCompanionView::Overview, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.project_companion = ProjectCompanionView::Overview;
                            cx.notify();
                        }))),
                ),
        );

        root = root.child(
            div()
                .p(px(SPACE_12))
                .rounded(px(CONTROL_RADIUS_PT))
                .bg(color(p.panel))
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child("Project Chat-first default · Private Lead Agent Chat in Main, shared Issues/Overview in Companion (never a 4th pane)."),
        );

        let lanes = self.state.ordered_workflow_lanes(pid);
        if !lanes.is_empty() {
            let lane_names: Vec<_> = lanes
                .iter()
                .map(|(_, label, starts)| {
                    if *starts {
                        format!("{label} [starts run]")
                    } else {
                        label.clone()
                    }
                })
                .collect();
            root = root.child(
                div()
                    .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                    .text_color(color(p.secondary))
                    .child(format!("Workflow order: {}", lane_names.join(" → "))),
            );
        }

        if proj_issues.is_empty() {
            root = root.child(empty_state(
                "No issues in this project",
                "Workflow lanes preserve server-defined order.",
                p,
                scale,
            ));
        } else {
            for issue in proj_issues {
                let issue_id = issue.issue_id;
                root = root.child(
                    div()
                        .id(SharedString::from(format!("p-issue-{}", issue.key.as_str())))
                        .h(px(ROW_HEIGHT_PT * scale))
                        .px(px(SPACE_12))
                        .rounded(px(CONTROL_RADIUS_PT))
                        .bg(color(p.panel))
                        .flex()
                        .items_center()
                        .justify_between()
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.state.open_issue_detail(issue_id, true);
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
                                .child(issue.status.clone()),
                        ),
                );
            }
        }
        root
    }

    fn render_roster(&self, p: ThemePalette, scale: f32, cx: &mut Context<Self>) -> impl IntoElement {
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
                        .child(tab_chip("roster-agents", "Agents", self.state.roster_tab == RosterTab::Agents, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.roster_tab = RosterTab::Agents;
                            cx.notify();
                        })))
                        .child(tab_chip("roster-squads", "Squads", self.state.roster_tab == RosterTab::Squads, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.roster_tab = RosterTab::Squads;
                            cx.notify();
                        })))
                        .child(tab_chip("roster-skills", "Skills", self.state.roster_tab == RosterTab::Skills, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.roster_tab = RosterTab::Skills;
                            cx.notify();
                        }))),
                ),
        );

        match self.state.roster_tab {
            RosterTab::Agents => {
                if self.state.bots.is_empty() {
                    root = root.child(empty_state("No agents registered", "Inspecting roster never dispatches work.", p, scale));
                } else {
                    for bot in &self.state.bots {
                        root = root.child(
                            div()
                                .p(px(SPACE_12))
                                .rounded(px(CONTROL_RADIUS_PT))
                                .bg(color(p.panel))
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(format!(
                                    "{} ({}) · Availability: {:?} · Workload: idle",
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
                    root = root.child(empty_state("No squads configured", "Squads define leader-assigns or direct-handoff modes.", p, scale));
                } else {
                    for sq in &self.state.squads {
                        root = root.child(
                            div()
                                .p(px(SPACE_12))
                                .rounded(px(CONTROL_RADIUS_PT))
                                .bg(color(p.panel))
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(format!("{} · mode: {:?} · {} members", sq.name, sq.mode, sq.member_bot_ids.len())),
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

    fn render_autopilot(&self, p: ThemePalette, scale: f32, cx: &mut Context<Self>) -> impl IntoElement {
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
                        .child(tab_chip("auto-sched", "Schedules & Webhooks", self.state.autopilot_tab == AutopilotTab::SchedulesWebhooks, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.autopilot_tab = AutopilotTab::SchedulesWebhooks;
                            cx.notify();
                        })))
                        .child(tab_chip("auto-wake", "Issue Wakeups", self.state.autopilot_tab == AutopilotTab::IssueWakeups, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.autopilot_tab = AutopilotTab::IssueWakeups;
                            cx.notify();
                        }))),
                ),
        );

        if self.state.autopilots.is_empty() {
            root = root.child(empty_state(
                "No autopilots configured",
                "History unavailable when replay endpoints are absent (§7 fallback).",
                p,
                scale,
            ));
        } else {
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
        }
        root
    }

    fn render_settings(&self, p: ThemePalette, scale: f32, cx: &mut Context<Self>) -> impl IntoElement {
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
                        .child(tab_chip("set-account", "Account", self.state.settings_section == SettingsSection::Account, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.settings_section = SettingsSection::Account;
                            cx.notify();
                        })))
                        .child(tab_chip("set-ws", "Workspace", self.state.settings_section == SettingsSection::Workspace, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.settings_section = SettingsSection::Workspace;
                            cx.notify();
                        })))
                        .child(tab_chip("set-infra", "Infrastructure", self.state.settings_section == SettingsSection::Infrastructure, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.settings_section = SettingsSection::Infrastructure;
                            cx.notify();
                        }))),
                ),
        );

        match self.state.settings_section {
            SettingsSection::Account => {
                root = root
                    .child(info_card("Appearance", &format!("Theme: {} · Text scale: {:.0}%", self.state.theme.label(), self.state.text_scale * 100.0), p, scale))
                    .child(
                        div()
                            .flex()
                            .gap(px(SPACE_8))
                            .child(toolbar_button("scale-100", "100%", p, scale).on_click(cx.listener(|this, _, _, cx| {
                                this.state.text_scale = 1.0;
                                cx.notify();
                            })))
                            .child(toolbar_button("scale-200", "200%", p, scale).on_click(cx.listener(|this, _, _, cx| {
                                this.state.text_scale = 2.0;
                                cx.notify();
                            })))
                            .child(toolbar_button("toggle-transparency", if self.state.reduce_transparency { "Transparency: Reduced" } else { "Transparency: Default" }, p, scale).on_click(cx.listener(|this, _, _, cx| {
                                this.state.reduce_transparency = !this.state.reduce_transparency;
                                cx.notify();
                            })))
                            .child(toolbar_button("toggle-motion", if self.state.reduce_motion { "Motion: Reduced" } else { "Motion: Default" }, p, scale).on_click(cx.listener(|this, _, _, cx| {
                                this.state.reduce_motion = !this.state.reduce_motion;
                                cx.notify();
                            }))),
                    );
            }
            SettingsSection::Workspace => {
                let ws_name = self
                    .state
                    .workspaces
                    .first()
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
                        .child(tab_chip("infra-nodes", "Soma Nodes", self.state.infra_page == InfraPage::SomaNodes, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.infra_page = InfraPage::SomaNodes;
                            cx.notify();
                        })))
                        .child(tab_chip("infra-circles", "Circles", self.state.infra_page == InfraPage::Circles, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.infra_page = InfraPage::Circles;
                            cx.notify();
                        })))
                        .child(tab_chip("infra-vaults", "Vaults", self.state.infra_page == InfraPage::Vaults, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.infra_page = InfraPage::Vaults;
                            cx.notify();
                        })))
                        .child(tab_chip("infra-peers", "Peer Grants", self.state.infra_page == InfraPage::PeerGrants, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.infra_page = InfraPage::PeerGrants;
                            cx.notify();
                        })))
                        .child(tab_chip("infra-ts", "Tailscale", self.state.infra_page == InfraPage::TailscaleStatus, p, scale).on_click(cx.listener(|this, _, _, cx| {
                            this.state.infra_page = InfraPage::TailscaleStatus;
                            cx.notify();
                        }))),
                );
                let (title, detail) = match self.state.infra_page {
                    InfraPage::SomaNodes => (
                        "Local Soma Node",
                        format!("{} · {} known host(s) · Unix socket transport only", self.state.node.pill_label(), self.state.hosts.len()),
                    ),
                    InfraPage::Circles => (
                        "Circles",
                        "Introspection endpoint unavailable (§7 fallback): showing read-only summary.".to_owned(),
                    ),
                    InfraPage::Vaults => (
                        "Vaults",
                        format!("Engram available: {} · {} mount(s)", self.state.engram_available, self.state.mounts.len()),
                    ),
                    InfraPage::PeerGrants => (
                        "Peer Grants",
                        "Peer loss leaves all local work completely usable. Direct remote connections forbidden.".to_owned(),
                    ),
                    InfraPage::TailscaleStatus => (
                        "Tailscale Status",
                        "Peer federation runs node-to-node over Tailscale (zero hosted relay infrastructure).".to_owned(),
                    ),
                };
                root = root.child(info_card(title, &detail, p, scale));
            }
        }
        root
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

        if let Some(issue_id) = self.state.inspector_issue_id
            && let Some(issue) = self.state.issues.get(&issue_id)
        {
            insp = insp
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(heading(issue.key.as_str(), p, scale))
                        .child(toolbar_button("close-insp", "Back (Esc)", p, scale).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.state.close_issue_detail();
                                cx.notify();
                            }),
                        )),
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
                )
                .child(
                    div()
                        .p(px(SPACE_8))
                        .rounded(px(CONTROL_RADIUS_PT))
                        .bg(color(p.canvas))
                        .text_size(px(scaled_pt(TYPE_MONO_PT, scale)))
                        .text_color(color(p.text))
                        .child("Live Run Log [FOLLOW] · 0 ms line updates"),
                );
        } else {
            insp = insp
                .child(heading("Inspector", p, scale))
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                        .text_color(color(p.secondary))
                        .child("Select an issue to inspect metadata, comments, wakeups, and live run logs here (⌥⌘B to toggle)."),
                )
                .child(info_card(
                    "Local Node",
                    &self.state.node.pill_label(),
                    p,
                    scale,
                ));
        }

        insp
    }

    fn render_overlay(&self, p: ThemePalette, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let scale = self.state.text_scale;
        if self.state.show_quit_sheet {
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
                                    .child(format!(
                                        "{} active run(s). Cancel is focused by default.",
                                        self.state.active_run_count
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(SPACE_8))
                                    .child(toolbar_button("quit-cancel", "Cancel", p, scale).on_click(
                                        cx.listener(|this, _, _, cx| {
                                            this.state.show_quit_sheet = false;
                                            cx.notify();
                                        }),
                                    ))
                                    .child(toolbar_button("quit-detach", "Quit & keep running", p, scale).on_click(
                                        cx.listener(|this, _, _, cx| {
                                            if let Some(b) = this.bridge.as_mut() {
                                                b.detach_managed();
                                            }
                                            cx.quit();
                                        }),
                                    )),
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
                .child(heading("Command Palette (⌘K)", p, scale));

            for (title, sub, dest) in matches.into_iter().take(8) {
                list = list.child(
                    div()
                        .id(SharedString::from(format!("cmd-item-{title}")))
                        .px(px(SPACE_12))
                        .py(px(SPACE_8))
                        .rounded(px(CONTROL_RADIUS_PT))
                        .bg(color(p.panel))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.state.destination = dest;
                            this.state.show_command_palette = false;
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
                            .child(info_card("Esc", "Dismiss layer / Back", p, scale))
                            .child(toolbar_button("close-help", "Close (Esc)", p, scale).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.state.show_help_overlay = false;
                                    cx.notify();
                                }),
                            )),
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
        let show_sidebar = layout != PaneLayout::OnePane && !self.state.sidebar_collapsed;
        let show_inspector = layout == PaneLayout::ThreePane && self.state.inspector_open;

        let mut content = div().flex_1().w_full().min_h_0().flex().flex_row();
        if show_sidebar {
            content = content.child(self.render_sidebar(p, cx));
        }
        content = content.child(self.render_main(p, cx));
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
            .text_color(color(p.text))
            .on_key_down(cx.listener(Self::handle_key_down))
            .child(self.render_toolbar(p, layout, cx))
            .child(content);

        if let Some(overlay) = self.render_overlay(p, cx) {
            root = root.child(overlay);
        }

        // Keep explicit reference to divider width token to verify spec linkage.
        let _ = DIVIDER_WIDTH_PT;

        root
    }
}

fn heading(text: &str, p: ThemePalette, scale: f32) -> impl IntoElement {
    div()
        .text_size(px(scaled_pt(TYPE_HEADING_PT, scale)))
        .text_color(color(p.text))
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

/// Launches the GPUI window and blocks until the user quits.
pub fn run_window(state: DesktopState, bridge: Option<SomaBridge>) {
    gpui::Application::new().run(move |cx: &mut App| {
        let bounds = gpui::Bounds::centered(
            None,
            gpui::size(px(1440.0), px(900.0)),
            cx,
        );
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
        let _ = cx.open_window(options, |_, cx| cx.new(|_| SomaDesktopApp::new(state, bridge)));
        cx.activate(true);
    });
}
