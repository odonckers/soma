//! Comprehensive contract tests for `soma-tui` covering §§4–8 and §§9–10 of
//! `docs/design/soma-clients.md`.

use std::collections::BTreeSet;
use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use soma_tui::apply_backend_msg;
use soma_tui::client::{BackendCmd, BackendMsg, ChatSendOutcome, fresh_cmd_id};
use soma_tui::input::{handle_key, handle_paste};
use soma_tui::render::render;
use soma_tui::state::{
    App, ApprovalFocus, ConfirmFocus, ConnBadge, DeliveryState, FocusPane, InspectorView,
    IssuesLayout, LayoutMode, MainView, ModalOverlay, board_lane_count, classify_layout,
};
use soma_tui::theme::Theme;
use synapse::ids::{
    ApprovalId, BotId, DaemonName, HostId, IssueId, IssueKey, ItemId, ProjectId, QualifiedAddress,
    RunId, Sequence, SessionId, ThreadId, Timestamp, TurnId, WorkspaceId,
};
use synapse::replay::ResyncReason;
use synapse::somad::{
    ApprovalDecision, ApprovalRecord, ApprovalState, ExecutionMode, InboxItem, IssuePriority,
    IssueRecord, ProjectRecord, RunLogLine, RunState, SessionRecord, SomadEvent, SomadSnapshot,
    TaskRunRecord, TransitionPreview, TurnDeltaFrame, WorkflowColumn, WorkflowDefinition,
    WorkspaceRecord,
};
use synapse::visibility::{Origin, Principal, PrincipalSubject};

fn ts(raw: &str) -> Timestamp {
    Timestamp::parse(raw).expect("valid timestamp")
}

fn render_to_string(app: &mut App, cols: u16, rows: u16, theme: Theme) -> String {
    let backend = TestBackend::new(cols, rows);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|f| render(f, app, theme))
        .expect("draw frame");
    let buf = terminal.backend().buffer();
    let mut lines = Vec::with_capacity(usize::from(rows));
    for y in 0..rows {
        let mut row = String::new();
        for x in 0..cols {
            row.push_str(buf[(x, y)].symbol());
        }
        lines.push(row);
    }
    lines.join("\n")
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(ch: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)
}

#[allow(clippy::too_many_lines)]
fn seeded_app() -> (
    App,
    HostId,
    WorkspaceId,
    ProjectId,
    IssueId,
    IssueId,
    ThreadId,
    RunId,
) {
    let host_id = HostId::new_v4();
    let ws_id = WorkspaceId::new_v4();
    let proj_id = ProjectId::new_v4();
    let parent_id = IssueId::new_v4();
    let child_id = IssueId::new_v4();
    let session_id = SessionId::new_v4();
    let thread_id = ThreadId::new_v4();
    let run_id = RunId::new_v4();
    let bot_id = BotId::new_v4();

    let mut app = App::new("owner", "soma@local", "unix", 500);
    app.conn = ConnBadge::Connected {
        host_name: "local".to_owned(),
        host_id,
        principal: "owner".to_owned(),
        role: "LocalUnixOwner".to_owned(),
    };
    app.negotiated_capabilities = BTreeSet::new();

    let ws = WorkspaceRecord {
        workspace_id: ws_id,
        slug: "oos".to_owned(),
        display_name: "OOS".to_owned(),
        revision: 1,
    };
    let proj = ProjectRecord {
        project_id: proj_id,
        workspace_id: ws_id,
        key_prefix: "OOS".to_owned(),
        name: "soma".to_owned(),
        execution_mode: ExecutionMode::Worktree,
        resources: vec![],
        saved_views: vec![],
        lead_thread_id: None,
        private_chat: None,
        tracker_binding: None,
        tracker_health: None,
        revision: 1,
    };
    let workflow = WorkflowDefinition {
        project_id: proj_id,
        name: "default".to_owned(),
        columns: vec![
            WorkflowColumn {
                key: "todo".to_owned(),
                label: "Todo".to_owned(),
                category: "todo".to_owned(),
                position: 0,
                handoff_bot: None,
                starts_run_on_enter: false,
                allowed_next: vec!["in_progress".to_owned()],
            },
            WorkflowColumn {
                key: "in_progress".to_owned(),
                label: "In Progress".to_owned(),
                category: "in_progress".to_owned(),
                position: 1,
                handoff_bot: Some(bot_id),
                starts_run_on_enter: true,
                allowed_next: vec!["in_review".to_owned()],
            },
            WorkflowColumn {
                key: "in_review".to_owned(),
                label: "In Review".to_owned(),
                category: "in_review".to_owned(),
                position: 2,
                handoff_bot: None,
                starts_run_on_enter: false,
                allowed_next: vec![],
            },
        ],
        revision: 1,
    };
    let parent = IssueRecord {
        issue_id: parent_id,
        key: IssueKey::parse("OOS-10").expect("key"),
        project_id: proj_id,
        title: "Parent issue".to_owned(),
        description: "Parent description".to_owned(),
        status: "todo".to_owned(),
        priority: IssuePriority::Medium,
        parent_id: None,
        stage: None,
        blocked_by: vec![],
        properties: std::collections::BTreeMap::default(),
        external_ref: None,
        human_assignees: vec![],
        bot_assignee: None,
        labels: vec![],
        sync_state: synapse::tracker::IssueSyncState::Native,
        source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
        revision: 1,
        updated_at: ts("2026-12-29T20:00:00Z"),
    };
    let child = IssueRecord {
        issue_id: child_id,
        key: IssueKey::parse("OOS-12").expect("key"),
        project_id: proj_id,
        title: "Build Soma TUI".to_owned(),
        description: "Ratatui client over soma-client".to_owned(),
        status: "in_progress".to_owned(),
        priority: IssuePriority::High,
        parent_id: Some(parent_id),
        stage: Some(1),
        blocked_by: vec![],
        properties: std::collections::BTreeMap::default(),
        external_ref: None,
        human_assignees: vec![],
        bot_assignee: None,
        labels: vec![],
        sync_state: synapse::tracker::IssueSyncState::Native,
        source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
        revision: 2,
        updated_at: ts("2026-12-29T20:05:00Z"),
    };
    app.apply_snapshot(SomadSnapshot::Workspace {
        workspace: ws,
        projects: vec![proj.clone()],
    });
    app.apply_snapshot(SomadSnapshot::Project {
        project: proj,
        workflow,
        issues: vec![parent, child],
    });
    app.apply_snapshot(SomadSnapshot::Inbox {
        items: vec![InboxItem {
            issue_id: child_id,
            issue_key: IssueKey::parse("OOS-12").expect("key"),
            title: "Build Soma TUI".to_owned(),
            unread: true,
            archived: false,
            subscribed: true,
            snoozed_until: None,
            latest_sequence: Sequence(5),
        }],
    });
    app.apply_snapshot(SomadSnapshot::Thread {
        session: SessionRecord {
            session_id,
            thread_id,
            title: "Lead Agent".to_owned(),
            peer_tainted: false,
            latest_sequence: Sequence(1),
            kind: synapse::somad::SessionKind::default(),
        },
        turns: vec![],
        roster: None,
        scope_summary: None,
        live_presence: vec![],
        turn_queue: vec![],
    });
    app.runs_by_issue.entry(child_id).or_default().insert(
        run_id,
        TaskRunRecord {
            run_id,
            issue_id: child_id,
            bot_id,
            host_id,
            state: RunState::Running,
            started_at: ts("2026-12-29T20:06:00Z"),
            finished_at: None,
            latest_run_seq: 0,
        },
    );
    (
        app, host_id, ws_id, proj_id, parent_id, child_id, thread_id, run_id,
    )
}

#[test]
fn layout_breakpoints_and_dividers_match_spec() {
    assert_eq!(classify_layout(120, 36), LayoutMode::Wide);
    assert_eq!(classify_layout(122, 36), LayoutMode::Wide);
    assert_eq!(classify_layout(123, 36), LayoutMode::Wide);
    assert_eq!(classify_layout(119, 36), LayoutMode::Standard);
    assert_eq!(classify_layout(80, 24), LayoutMode::Standard);
    assert_eq!(classify_layout(80, 23), LayoutMode::Compact);
    assert_eq!(classify_layout(60, 16), LayoutMode::Compact);
    assert_eq!(classify_layout(50, 12), LayoutMode::Undersized);

    // Exact lane math (§6.4)
    assert_eq!(board_lane_count(42), 1); // 42-col companion beside Chat
    assert_eq!(board_lane_count(54), 1); // 120 cols
    assert_eq!(board_lane_count(56), 1); // 122 cols
    assert_eq!(board_lane_count(57), 2); // 123 cols

    let (mut app, ..) = seeded_app();
    app.main_view = MainView::FocusedIssues;
    app.issues_layout = IssuesLayout::Board;

    let frame_120 = render_to_string(&mut app, 120, 36, Theme::color_unicode());
    let header_120: Vec<char> = frame_120.lines().next().unwrap().chars().collect();
    // 1-based cols 23 and 78 => 0-based indices 22 and 77
    assert_eq!(header_120[22], '│', "divider 1 must sit at 1-based col 23");
    assert_eq!(header_120[77], '│', "divider 2 must sit at 1-based col 78");
    assert!(frame_120.contains("1 lane(s) (W=54)"));

    let frame_122 = render_to_string(&mut app, 122, 36, Theme::color_unicode());
    assert!(frame_122.contains("1 lane(s) (W=56)"));

    let frame_123 = render_to_string(&mut app, 123, 36, Theme::color_unicode());
    assert!(frame_123.contains("2 lane(s) (W=57)"));

    let frame_50 = render_to_string(&mut app, 50, 12, Theme::no_color_ascii());
    assert!(frame_50.contains("Resize >= 60x16"));
    assert!(frame_50.contains("Decisions disabled"));
}

#[test]
fn companion_toggle_preserves_chat_and_selection_and_back_restores_companion() {
    let (mut app, .., child_id, _, _) = seeded_app();
    app.main_view = MainView::ProjectChat;
    app.inspector = InspectorView::IssuesCompanion;
    app.focus = FocusPane::Inspector;
    app.issue_cursor = 1; // OOS-12
    app.sync_selected_issue_from_cursor();
    assert_eq!(app.selected_issue_id, Some(child_id));

    // Toggle List -> Board inside 42-col companion beside Chat
    handle_key(&mut app, key(KeyCode::Char('v')));
    assert_eq!(app.main_view, MainView::ProjectChat);
    assert_eq!(app.issues_layout, IssuesLayout::Board);
    assert_eq!(app.selected_issue_id, Some(child_id));
    let out = render_to_string(&mut app, 120, 36, Theme::color_unicode());
    assert!(out.contains("1 lane(s) (W=42)"));

    // Open Issue Detail from companion -> Esc restores IssuesCompanion & selected ID
    handle_key(&mut app, key(KeyCode::Enter));
    assert!(matches!(
        app.inspector,
        InspectorView::IssueDetail {
            from_companion: true,
            ..
        }
    ));
    handle_key(&mut app, key(KeyCode::Esc));
    assert_eq!(app.inspector, InspectorView::IssuesCompanion);
    assert_eq!(app.selected_issue_id, Some(child_id));
}

#[test]
fn move_run_start_warning_cancel_dispatches_nothing() {
    let (mut app, .., child_id, _, _) = seeded_app();
    app.main_view = MainView::FocusedIssues;
    app.focus = FocusPane::Main;
    app.issue_cursor = 1;
    let cmds = handle_key(&mut app, key(KeyCode::Char('m')));
    assert!(matches!(
        cmds.as_slice(),
        [BackendCmd::PreviewTransition { .. }]
    ));
    apply_backend_msg(
        &mut app,
        BackendMsg::TransitionPreview(TransitionPreview {
            issue_id: child_id,
            from_status: "todo".to_owned(),
            to_status: "in_progress".to_owned(),
            starts_run: true,
            handoff_bot: None,
        }),
    );
    // First Enter triggers warning confirmation, dispatches nothing.
    let c1 = handle_key(&mut app, key(KeyCode::Enter));
    assert!(c1.is_empty());
    // Esc cancels with zero dispatches.
    let c2 = handle_key(&mut app, key(KeyCode::Esc));
    assert!(c2.is_empty());
    assert!(app.modal.is_none());
}

#[test]
fn unicode_draft_survives_live_resize_and_paste_is_inert() {
    let (mut app, ..) = seeded_app();
    app.main_view = MainView::Chat;
    app.compose_active = true;
    let sample = "東京 e\u{0301} 👨‍👩‍👧‍👦\nline2";
    handle_paste(&mut app, sample);
    // Return inserts newline, never sends.
    let c = handle_key(&mut app, key(KeyCode::Enter));
    assert!(c.is_empty());
    let expected = format!("{sample}\n");
    assert_eq!(app.current_draft(), expected);

    // Resize sequence §10.3
    for (cols, rows) in [
        (140, 20),
        (100, 40),
        (120, 36),
        (122, 36),
        (123, 36),
        (50, 12),
        (80, 24),
    ] {
        let _ = render_to_string(&mut app, cols, rows, Theme::color_unicode());
    }
    assert_eq!(app.current_draft(), expected);
}

#[test]
fn lost_ack_send_marks_unknown_and_blocks_blind_resend() {
    let (mut app, _, _, _, _, _, thread_id, _) = seeded_app();
    app.main_view = MainView::Chat;
    app.compose_active = true;
    handle_paste(&mut app, "hello world");
    let key_id = app.current_draft_key().unwrap();
    let cmds = handle_key(&mut app, ctrl('g'));
    assert!(matches!(cmds.as_slice(), [BackendCmd::SendChat { .. }]));
    let cmd_id = match &cmds[0] {
        BackendCmd::SendChat { command_id, .. } => *command_id,
        _ => unreachable!(),
    };

    apply_backend_msg(
        &mut app,
        BackendMsg::ChatResult {
            key: key_id.clone(),
            command_id: cmd_id,
            text: "hello world".to_owned(),
            result: ChatSendOutcome::Unknown("lost ack".to_owned()),
        },
    );
    assert!(matches!(
        app.current_delivery(),
        DeliveryState::Unknown { .. }
    ));
    assert_eq!(app.current_draft(), "hello world");

    // Re-entering compose and pressing Ctrl-G must NOT blindly resend.
    app.compose_active = true;
    let resend = handle_key(&mut app, ctrl('g'));
    assert!(
        resend.is_empty(),
        "must block blind resend on unknown delivery"
    );

    // TurnDelta reconciles cleanly with TurnCommitted without duplicate turns.
    let turn_id = TurnId::new_v4();
    let item_id = ItemId::new_v4();
    app.apply_turn_delta(&TurnDeltaFrame {
        subscription_id: synapse::ids::SubscriptionId(1),
        thread_id,
        turn_id,
        item_id,
        bot_id: None,
        chunk_index: 0,
        text_delta: "partial ".to_owned(),
    });
    app.apply_turn_delta(&TurnDeltaFrame {
        subscription_id: synapse::ids::SubscriptionId(1),
        thread_id,
        turn_id,
        item_id,
        bot_id: None,
        chunk_index: 1,
        text_delta: "reply".to_owned(),
    });
    let origin = Origin::new(
        "chief",
        Principal {
            subject: PrincipalSubject::Bot {
                id: BotId::new_v4(),
            },
            display_name: Some("Chief".to_owned()),
        },
        DaemonName::parse("local").unwrap(),
        vec![],
    );
    app.apply_event(
        Sequence(2),
        SomadEvent::TurnCommitted {
            thread_id,
            turn_id,
            item_id,
            origin,
            text: "partial reply".to_owned(),
            roster_revision: None,
            conf_audience: std::collections::BTreeSet::default(),
            mentions: vec![],
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: None,
            sender_device_id: None,
        },
    );
    assert!(app.streaming_by_thread.get(&thread_id).unwrap().is_empty());
    assert_eq!(app.turns_by_thread.get(&thread_id).unwrap().len(), 1);
    let _ = fresh_cmd_id();
}

#[test]
fn run_log_dedup_gap_frozen_scrollback_and_pressure_cap() {
    let (mut app, host_id, _, _, _, child_id, _, run_id) = seeded_app();
    let push_seq = |app: &mut App, seq: u64, text: &str| {
        app.apply_event(
            Sequence(seq),
            SomadEvent::RunLogAppended {
                line: RunLogLine {
                    run_id,
                    run_seq: seq,
                    stream: "stdout".to_owned(),
                    text: text.to_owned(),
                    timestamp: ts("2026-12-29T20:10:00Z"),
                },
            },
        );
    };

    push_seq(&mut app, 1, "one");
    push_seq(&mut app, 2, "two");
    push_seq(&mut app, 1, "dup-one");
    push_seq(&mut app, 2, "dup-two");
    push_seq(&mut app, 4, "four"); // missing seq 3

    let log = app.run_logs.get(&run_id).unwrap();
    assert_eq!(log.lines.len(), 3, "duplicates must not be appended");
    assert_eq!(log.unavailable_count(), 1, "missing seq 3 must be tracked");

    // Scroll back freezes viewport and increments counter.
    let log = app.run_logs.get_mut(&run_id).unwrap();
    log.scroll_up(1);
    assert!(!log.follow);
    push_seq(&mut app, 5, "five");
    assert_eq!(
        app.run_logs.get(&run_id).unwrap().new_events_while_paused,
        1
    );

    // f resumes follow.
    app.inspector = InspectorView::RunLog {
        run_id,
        issue_id: child_id,
        from_companion: false,
    };
    app.focus = FocusPane::Inspector;
    handle_key(&mut app, key(KeyCode::Char('f')));
    assert!(app.run_logs.get(&run_id).unwrap().follow);
    assert_eq!(
        app.run_logs.get(&run_id).unwrap().new_events_while_paused,
        0
    );

    // Run completion NEVER mutates issue status.
    let before_status = app.issues.get(&child_id).unwrap().status.clone();
    app.apply_event(
        Sequence(10),
        SomadEvent::RunUpdated {
            run: TaskRunRecord {
                run_id,
                issue_id: child_id,
                bot_id: BotId::new_v4(),
                host_id,
                state: RunState::Succeeded,
                started_at: ts("2026-12-29T20:06:00Z"),
                finished_at: Some(ts("2026-12-29T20:11:00Z")),
                latest_run_seq: 5,
            },
        },
    );
    assert_eq!(app.issues.get(&child_id).unwrap().status, before_status);

    // Stream pressure: 6,000 events (100/s * 60s) with 500-event cap + 20 search paints.
    for seq in 6..=6005u64 {
        push_seq(&mut app, seq, "pressure line payload");
    }
    let log = app.run_logs.get(&run_id).unwrap();
    assert_eq!(log.lines.len(), 500);
    assert_eq!(log.peak_buffered, 500);

    let mut within_100ms = 0usize;
    for _ in 0..20 {
        let start = Instant::now();
        app.modal = Some(ModalOverlay::Palette {
            query: "OOS-12".to_owned(),
            cursor: 0,
            invoking_focus: FocusPane::Inspector,
        });
        let _ = render_to_string(&mut app, 120, 36, Theme::color_unicode());
        app.modal = None;
        if start.elapsed().as_millis() <= 100 {
            within_100ms += 1;
        }
    }
    assert!(
        within_100ms >= 19,
        "expected >=19/20 search paints <=100ms, got {within_100ms}"
    );
}

#[test]
fn approval_safety_invariants_and_revocation_purge() {
    let (mut app, host_id, ..) = seeded_app();
    let aid = ApprovalId::new_v4();
    let approval = ApprovalRecord {
        approval_id: aid,
        requester: QualifiedAddress::parse("chief@local").unwrap(),
        host_id,
        requested_action: "Promote doc to circle:family".to_owned(),
        scope: "circle:family".to_owned(),
        consequences: "Exposes draft to family circle".to_owned(),
        state: ApprovalState::Pending,
        revision: 1,
        expires_at: ts("2099-01-01T00:00:00Z"),
    };

    // Arrival while composing NEVER steals focus.
    app.main_view = MainView::Chat;
    app.compose_active = true;
    app.apply_event(Sequence(1), SomadEvent::ApprovalUpdated { approval });
    assert!(app.compose_active);
    assert_eq!(app.pending_approvals_count(), 1);

    // Explicit open lands on neutral Defer control.
    app.compose_active = false;
    app.open_approval_review(aid);
    assert_eq!(
        app.approval_review.as_ref().unwrap().focus,
        ApprovalFocus::Defer
    );

    // Move to Approve -> Enter opens 2-step confirmation with Back focused.
    handle_key(&mut app, key(KeyCode::Right));
    assert_eq!(
        app.approval_review.as_ref().unwrap().focus,
        ApprovalFocus::Approve
    );
    handle_key(&mut app, key(KeyCode::Enter));
    assert_eq!(
        app.approval_review.as_ref().unwrap().confirm,
        Some((ApprovalDecision::Approve, ConfirmFocus::Back))
    );

    // Move to Confirm, verify held/Repeat Enter is IGNORED.
    handle_key(&mut app, key(KeyCode::Right));
    let held = KeyEvent::new_with_kind(KeyCode::Enter, KeyModifiers::NONE, KeyEventKind::Repeat);
    assert!(handle_key(&mut app, held).is_empty());

    // Fresh Enter submits and locks approval across Esc dismissal & reopen.
    let submitted = handle_key(&mut app, key(KeyCode::Enter));
    assert!(matches!(
        submitted.as_slice(),
        [BackendCmd::DecideApproval { .. }]
    ));
    handle_key(&mut app, key(KeyCode::Esc));
    assert!(app.approval_locks.contains_key(&aid));
    app.open_approval_review(aid);
    assert!(
        app.revalidate_approval(app.approval_review.as_ref().unwrap())
            .is_err()
    );

    // VisibilityRevoked immediately purges cached content and drafts.
    app.apply_resync(ResyncReason::VisibilityRevoked, None);
    assert!(app.issues.is_empty());
    assert!(app.drafts.is_empty());
    assert!(app.approvals.is_empty());
    assert_eq!(app.docs.len(), 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn vex_review_regressions_all_fixed() {
    use soma_tui::client::ApprovalSendOutcome;
    use synapse::ids::PersonId;

    // 1. Project chat targets only its bound thread; unmapped project shows Unknown & isolates draft.
    let (mut app, _, _, _, _, _, tid, _) = seeded_app();
    let proj_a = app.projects[0].project_id;
    app.bind_project_thread(proj_a, tid);
    let mut proj_b = app.projects[0].clone();
    proj_b.project_id = ProjectId::new_v4();
    proj_b.name = "Second".to_owned();
    proj_b.key_prefix = "SEC".to_owned();
    app.projects.push(proj_b.clone());

    app.main_view = MainView::ProjectChat;
    app.active_project_id = Some(proj_a);
    app.compose_active = true;
    handle_paste(&mut app, "draft for soma");
    handle_key(&mut app, key(KeyCode::Esc));

    app.active_project_id = Some(proj_b.project_id);
    assert!(app.current_audience_label().starts_with("Unknown"));
    assert_eq!(app.current_draft(), "");
    app.compose_active = true;
    assert!(handle_key(&mut app, ctrl('g')).is_empty());

    // 2. VisibilityRevoked purges open comment editors and inbox undo records.
    let (mut app, ..) = seeded_app();
    handle_key(&mut app, key(KeyCode::Enter));
    handle_key(&mut app, key(KeyCode::Char('e')));
    handle_paste(&mut app, "secret reply");
    app.apply_resync(ResyncReason::VisibilityRevoked, None);
    assert!(app.modal.is_none());
    assert!(!render_to_string(&mut app, 120, 36, Theme::color_unicode()).contains("secret reply"));
    assert!(handle_key(&mut app, ctrl('g')).is_empty());

    let (mut app, ..) = seeded_app();
    handle_key(&mut app, key(KeyCode::Char('e')));
    app.apply_resync(ResyncReason::VisibilityRevoked, None);
    handle_key(&mut app, key(KeyCode::Char('z')));
    assert!(app.inbox.is_empty());

    // 3. Hidden inspector opens automatically when opening approval review; cannot submit invisibly.
    let (mut app, host_id, ..) = seeded_app();
    let aid = ApprovalId::new_v4();
    let approval = ApprovalRecord {
        approval_id: aid,
        requester: QualifiedAddress::parse("chief@local").unwrap(),
        host_id,
        requested_action: "Promote".to_owned(),
        scope: "circle:family".to_owned(),
        consequences: "Expose".to_owned(),
        state: ApprovalState::Pending,
        revision: 1,
        expires_at: ts("2099-01-01T00:00:00Z"),
    };
    app.apply_event(
        Sequence(1),
        SomadEvent::ApprovalUpdated {
            approval: approval.clone(),
        },
    );
    app.inspector_open = false;
    app.open_approval_review(aid);
    assert!(app.inspector_open);

    // 4. Approval conflict keeps lock until refresh; timeout clears lock on authoritative Pending refresh.
    handle_key(&mut app, key(KeyCode::Right));
    handle_key(&mut app, key(KeyCode::Enter));
    handle_key(&mut app, key(KeyCode::Right));
    assert!(matches!(
        handle_key(&mut app, key(KeyCode::Enter)).as_slice(),
        [BackendCmd::DecideApproval { .. }]
    ));
    apply_backend_msg(
        &mut app,
        BackendMsg::ApprovalResult {
            approval_id: aid,
            outcome: ApprovalSendOutcome::Rejected("conflict".to_owned()),
        },
    );
    assert!(app.approval_locks.contains_key(&aid));
    apply_backend_msg(
        &mut app,
        BackendMsg::ApprovalRefreshed {
            approval_id: aid,
            result: Ok(approval.clone()),
        },
    );
    assert!(!app.approval_locks.contains_key(&aid));

    // 5. Board actions target visible card in selected lane only.
    let (mut app, _, _, _, parent, child, _, _) = seeded_app();
    app.main_view = MainView::FocusedIssues;
    app.issues_layout = IssuesLayout::Board;
    app.focus = FocusPane::Main;
    handle_key(&mut app, key(KeyCode::Right)); // in_progress lane (contains child OOS-12 only)
    let cmds = handle_key(&mut app, key(KeyCode::Char('m')));
    assert!(matches!(
        cmds.as_slice(),
        [BackendCmd::PreviewTransition { issue_id, .. }] if *issue_id == child
    ));
    assert_ne!(parent, child);

    // 6. Move blocks submit without a matching preview.
    let (mut app, ..) = seeded_app();
    app.main_view = MainView::FocusedIssues;
    app.focus = FocusPane::Main;
    handle_key(&mut app, key(KeyCode::Char('m')));
    handle_key(&mut app, key(KeyCode::Down));
    assert!(handle_key(&mut app, key(KeyCode::Enter)).is_empty());

    // 7. Lost ack reconciles on committed turn and unlocks edited draft send.
    let (mut app, _, _, _, _, _, thread_id, _) = seeded_app();
    app.main_view = MainView::Chat;
    app.compose_active = true;
    handle_paste(&mut app, "hello world");
    let dk = app.current_draft_key().unwrap();
    let sent = handle_key(&mut app, ctrl('g'));
    let cmd_id = match &sent[0] {
        BackendCmd::SendChat { command_id, .. } => *command_id,
        _ => unreachable!(),
    };
    apply_backend_msg(
        &mut app,
        BackendMsg::ChatResult {
            key: dk.clone(),
            command_id: cmd_id,
            text: "hello world".to_owned(),
            result: ChatSendOutcome::Unknown("timeout".to_owned()),
        },
    );
    let origin = Origin::new(
        "owner",
        Principal {
            subject: PrincipalSubject::Person {
                id: PersonId::new_v4(),
            },
            display_name: Some("owner".to_owned()),
        },
        DaemonName::parse("local").unwrap(),
        vec![],
    );
    app.apply_event(
        Sequence(2),
        SomadEvent::TurnCommitted {
            thread_id,
            turn_id: TurnId::new_v4(),
            item_id: ItemId::new_v4(),
            origin,
            text: "hello world".to_owned(),
            roster_revision: None,
            conf_audience: std::collections::BTreeSet::default(),
            mentions: vec![],
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: None,
            sender_device_id: None,
        },
    );
    // Passive TurnCommitted cannot prove which client/CommandId produced the turn;
    // keep Unknown and draft until the authoritative CommandId receipt arrives.
    assert!(matches!(
        app.current_delivery(),
        DeliveryState::Unknown { .. }
    ));
    assert_eq!(app.current_draft(), "hello world");
    apply_backend_msg(
        &mut app,
        BackendMsg::ChatResult {
            key: dk,
            command_id: cmd_id,
            text: "hello world".to_owned(),
            result: ChatSendOutcome::Accepted {
                turn_id: TurnId::new_v4(),
                sequence: Sequence(2),
            },
        },
    );
    assert!(!matches!(
        app.current_delivery(),
        DeliveryState::Unknown { .. }
    ));
    app.compose_active = true;
    handle_paste(&mut app, "next message");
    assert_eq!(handle_key(&mut app, ctrl('g')).len(), 1);

    // 9. Paused log stays sequence-anchored when new lines arrive.
    let (mut app, _, _, _, _, _, _, run_id) = seeded_app();
    for seq in 1..=10u64 {
        app.apply_event(
            Sequence(seq),
            SomadEvent::RunLogAppended {
                line: RunLogLine {
                    run_id,
                    run_seq: seq,
                    stream: "stdout".to_owned(),
                    text: "row".to_owned(),
                    timestamp: ts("2026-12-29T20:10:00Z"),
                },
            },
        );
    }
    app.run_logs.get_mut(&run_id).unwrap().scroll_up(2);
    let before = app.run_logs[&run_id].visible_entries(2);
    app.apply_event(
        Sequence(11),
        SomadEvent::RunLogAppended {
            line: RunLogLine {
                run_id,
                run_seq: 11,
                stream: "stdout".to_owned(),
                text: "row".to_owned(),
                timestamp: ts("2026-12-29T20:10:00Z"),
            },
        },
    );
    let after = app.run_logs[&run_id].visible_entries(2);
    assert_eq!(before, after);

    // 10. 60x16 list window keeps focused cursor visible.
    let (mut app, _, _, _, parent, _, _, _) = seeded_app();
    for n in 13..=25u32 {
        let mut item = app.issues[&parent].clone();
        item.issue_id = IssueId::new_v4();
        item.key = IssueKey::parse(&format!("OOS-{n}")).unwrap();
        app.issues.insert(item.issue_id, item);
    }
    app.main_view = MainView::FocusedIssues;
    app.focus = FocusPane::Main;
    for _ in 0..14 {
        handle_key(&mut app, key(KeyCode::Down));
    }
    let last_key = app.filtered_issues()[app.issue_cursor]
        .key
        .as_str()
        .to_owned();
    assert!(render_to_string(&mut app, 60, 16, Theme::color_unicode()).contains(&last_key));
}

#[test]
fn interleaved_stream_pressure_search_paints_within_100ms() {
    for cap in [500usize, 2000usize] {
        let (mut app, _, _, _, _, _, _, run_id) = seeded_app();
        app.max_log_lines = cap;
        let mut within_100ms = 0usize;
        for seq in 1..=6000u64 {
            app.apply_event(
                Sequence(seq),
                SomadEvent::RunLogAppended {
                    line: RunLogLine {
                        run_id,
                        run_seq: seq,
                        stream: "stdout".to_owned(),
                        text: "interleaved pressure line".to_owned(),
                        timestamp: ts("2026-12-29T20:10:00Z"),
                    },
                },
            );
            if seq % 300 == 0 {
                let start = Instant::now();
                app.modal = Some(ModalOverlay::Palette {
                    query: "OOS-12".to_owned(),
                    cursor: 0,
                    invoking_focus: FocusPane::Main,
                });
                let _ = render_to_string(&mut app, 120, 36, Theme::color_unicode());
                app.modal = None;
                if start.elapsed().as_millis() <= 100 {
                    within_100ms += 1;
                }
            }
        }
        let log = app.run_logs.get(&run_id).unwrap();
        assert!(log.peak_buffered <= cap);
        assert!(
            within_100ms >= 19,
            "cap={cap}: expected >=19/20 <=100ms, got {within_100ms}"
        );
    }
}

#[tokio::test]
async fn tls_authenticated_endpoint_accepts_valid_pin_and_rejects_wrong_pin() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use sha2::{Digest, Sha256};
    use soma_client::HostConnection;
    use soma_tui::cli::Cli;
    use std::fmt::Write as _;
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("self-signed cert");
    let cert_der = cert.der().clone();
    let pin: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();
    let mut pin_hex = String::with_capacity(64);
    for b in &pin {
        let _ = write!(pin_hex, "{b:02x}");
    }
    let wrong_hex = "ff".repeat(32);

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
        )
        .expect("server tls config");
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();

    let server = tokio::spawn(async move {
        // Accept two TLS handshakes: first succeeds TLS and gets EOF, second is rejected by client pin.
        for _ in 0..2 {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        }
    });

    let make_cli = |pin_s: String| Cli {
        unix: None,
        tcp: Some(addr.clone()),
        host_label: "tls-test".to_owned(),
        tls_server_name: Some("localhost".to_owned()),
        tls_pin_sha256: Some(pin_s),
        tls_ca_pem: None,
        tls_pairing: false,
        bearer: Some("test-bearer-token".to_owned()),
        bearer_env: None,
        scoped_agent: None,
        pairing_code: None,
        device_name: "soma-tui".to_owned(),
        workspace: None,
        account: "owner".to_owned(),
        no_color: false,
        ascii: false,
        max_log_lines: 500,
    };

    // Valid pin passes TLS verification (fails only at Synapse EOF since stub server closes after TLS).
    let valid_err = HostConnection::connect(make_cli(pin_hex).build_endpoint().unwrap())
        .await
        .expect_err("stub server closes after TLS");
    assert!(
        !matches!(valid_err, soma_client::ClientError::Tls(_)),
        "valid pin must pass TLS verification, got {valid_err:?}"
    );

    // Wrong pin MUST fail closed with ClientError::Tls.
    let bad_err = HostConnection::connect(make_cli(wrong_hex).build_endpoint().unwrap())
        .await
        .expect_err("wrong pin must be rejected");
    assert!(
        matches!(bad_err, soma_client::ClientError::Tls(_)),
        "wrong pin must return ClientError::Tls, got {bad_err:?}"
    );

    let _ = server.await;
}

#[test]
#[allow(clippy::too_many_lines)]
fn vex_second_pass_regressions_all_fixed() {
    use synapse::ids::BotId;

    // 1. No substring auto-binding: a bot session containing "soma" must NOT bind to project "soma".
    let (mut app, ..) = seeded_app();
    let bot_session = SessionRecord {
        session_id: SessionId::new_v4(),
        thread_id: ThreadId::new_v4(),
        title: "Soma Auditor".to_owned(),
        peer_tainted: false,
        latest_sequence: Sequence(0),
        kind: synapse::somad::SessionKind::default(),
    };
    let proj_id = app.projects[0].project_id;
    app.apply_snapshot(SomadSnapshot::Thread {
        session: bot_session,
        turns: vec![],
        roster: None,
        scope_summary: None,
        live_presence: vec![],
        turn_queue: vec![],
    });
    assert!(!app.project_threads.contains_key(&proj_id));
    app.main_view = MainView::ProjectChat;
    app.active_project_id = Some(proj_id);
    assert!(app.current_audience_label().starts_with("Unknown"));
    assert!(handle_key(&mut app, ctrl('g')).is_empty());

    // 2. Old bot turn "ok" must NOT falsely acknowledge a new timed-out "ok" send.
    let (mut app, _, _, _, _, _, tid, _) = seeded_app();
    let old = TurnId::new_v4();
    let bot_origin = Origin::new(
        "chief",
        Principal {
            subject: PrincipalSubject::Bot {
                id: BotId::new_v4(),
            },
            display_name: None,
        },
        DaemonName::parse("local").unwrap(),
        vec![],
    );
    app.apply_event(
        Sequence(2),
        SomadEvent::TurnCommitted {
            thread_id: tid,
            turn_id: old,
            item_id: ItemId::new_v4(),
            origin: bot_origin,
            text: "ok".to_owned(),
            roster_revision: None,
            conf_audience: std::collections::BTreeSet::default(),
            mentions: vec![],
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: None,
            sender_device_id: None,
        },
    );
    let history = SomadSnapshot::Thread {
        session: app.sessions[0].clone(),
        turns: app.turns_by_thread[&tid].clone(),
        roster: None,
        scope_summary: None,
        live_presence: vec![],
        turn_queue: vec![],
    };
    app.main_view = MainView::Chat;
    app.compose_active = true;
    handle_paste(&mut app, "ok");
    let dk = app.current_draft_key().unwrap();
    let sent = handle_key(&mut app, ctrl('g'));
    let cmd_id = match &sent[0] {
        BackendCmd::SendChat { command_id, .. } => *command_id,
        _ => unreachable!(),
    };
    apply_backend_msg(
        &mut app,
        BackendMsg::ChatResult {
            key: dk,
            command_id: cmd_id,
            text: "ok".to_owned(),
            result: ChatSendOutcome::Unknown("timeout".to_owned()),
        },
    );
    app.apply_snapshot(history);
    assert!(matches!(
        app.current_delivery(),
        DeliveryState::Unknown { .. }
    ));
    assert_eq!(app.current_draft(), "ok");

    // 3. Compact 60x16 approval review pins confirmation controls visibly.
    let (mut app, host_id, ..) = seeded_app();
    let aid = ApprovalId::new_v4();
    let approval = ApprovalRecord {
        approval_id: aid,
        requester: QualifiedAddress::parse("chief@local").unwrap(),
        host_id,
        requested_action: "Promote doc".to_owned(),
        scope: "circle:family".to_owned(),
        consequences: "Review these effects. ".repeat(16),
        state: ApprovalState::Pending,
        revision: 1,
        expires_at: ts("2099-01-01T00:00:00Z"),
    };
    app.apply_event(
        Sequence(1),
        SomadEvent::ApprovalUpdated {
            approval: approval.clone(),
        },
    );
    let _ = render_to_string(&mut app, 60, 16, Theme::color_unicode());
    app.open_approval_review(aid);
    handle_key(&mut app, key(KeyCode::Right));
    handle_key(&mut app, key(KeyCode::Enter));
    handle_key(&mut app, key(KeyCode::Right));
    let view = render_to_string(&mut app, 60, 16, Theme::color_unicode());
    assert!(view.contains("Confirm Approve"));

    // 4. Held Enter / Repeat NEVER confirms a run-starting move.
    let (mut app, _, _, _, parent, _, _, _) = seeded_app();
    app.main_view = MainView::FocusedIssues;
    app.focus = FocusPane::Main;
    handle_key(&mut app, key(KeyCode::Char('m')));
    handle_key(&mut app, key(KeyCode::Down));
    apply_backend_msg(
        &mut app,
        BackendMsg::TransitionPreview(TransitionPreview {
            issue_id: parent,
            from_status: "todo".to_owned(),
            to_status: "in_progress".to_owned(),
            starts_run: true,
            handoff_bot: None,
        }),
    );
    assert!(handle_key(&mut app, key(KeyCode::Enter)).is_empty());
    let held = KeyEvent::new_with_kind(KeyCode::Enter, KeyModifiers::NONE, KeyEventKind::Repeat);
    assert!(handle_key(&mut app, held).is_empty());

    // 5. SessionsListed metadata update preserves loaded thread history.
    let (mut app, _, _, _, _, _, tid, _) = seeded_app();
    app.apply_event(
        Sequence(5),
        SomadEvent::TurnCommitted {
            thread_id: tid,
            turn_id: TurnId::new_v4(),
            item_id: ItemId::new_v4(),
            origin: Origin::new(
                "owner",
                Principal {
                    subject: PrincipalSubject::Person {
                        id: synapse::ids::PersonId::new_v4(),
                    },
                    display_name: None,
                },
                DaemonName::parse("local").unwrap(),
                vec![],
            ),
            text: "kept history".to_owned(),
            roster_revision: None,
            conf_audience: std::collections::BTreeSet::default(),
            mentions: vec![],
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: None,
            sender_device_id: None,
        },
    );
    let sessions = app.sessions.clone();
    let epoch = app.reset_epoch;
    apply_backend_msg(&mut app, BackendMsg::SessionsListed { epoch, sessions });
    assert_eq!(app.turns_by_thread[&tid].len(), 1);

    // 6. Board lane windowing at 60x16 keeps focused card OOS-25 visible.
    let (mut app, _, _, _, parent, _, _, _) = seeded_app();
    for n in 13..=25u32 {
        let mut item = app.issues[&parent].clone();
        item.issue_id = IssueId::new_v4();
        item.key = IssueKey::parse(&format!("OOS-{n}")).unwrap();
        app.issues.insert(item.issue_id, item);
    }
    app.main_view = MainView::FocusedIssues;
    app.issues_layout = IssuesLayout::Board;
    app.focus = FocusPane::Main;
    for _ in 0..13 {
        handle_key(&mut app, key(KeyCode::Down));
    }
    let target = app.focused_issue().unwrap().key.as_str().to_owned();
    assert!(render_to_string(&mut app, 60, 16, Theme::color_unicode()).contains(&target));

    // 7. Rejected issue comment reply retains its draft when reopened with `e`.
    let (mut app, ..) = seeded_app();
    handle_key(&mut app, key(KeyCode::Enter));
    handle_key(&mut app, key(KeyCode::Char('e')));
    handle_paste(&mut app, "reply to issue");
    let cmds = handle_key(&mut app, ctrl('g'));
    let cmd_id = match &cmds[0] {
        BackendCmd::AddComment { command_id, .. } => *command_id,
        _ => unreachable!(),
    };
    apply_backend_msg(
        &mut app,
        BackendMsg::CommentDone {
            command_id: cmd_id,
            result: Err("rejected".to_owned()),
        },
    );
    handle_key(&mut app, key(KeyCode::Char('e')));
    assert!(matches!(
        &app.modal,
        Some(ModalOverlay::CommentCompose { text, .. }) if text == "reply to issue"
    ));
}

#[test]
fn pass9_workspace_epoch_guard_and_quit_flush() {
    // 1. Late untagged SomadSnapshot::Workspace after VisibilityRevoked is rejected.
    let (mut app, ..) = seeded_app();
    let workspace = app.workspaces[0].clone();
    let mut projects = app.projects.clone();
    projects[0].name = "PriorProject".to_owned();
    let cmds = handle_key(&mut app, key(KeyCode::Char('R')));
    assert!(matches!(
        cmds.as_slice(),
        [BackendCmd::RefreshAll { epoch: 0 }]
    ));
    app.apply_resync(ResyncReason::VisibilityRevoked, None);
    assert!(app.workspaces.is_empty() && app.projects.is_empty());
    apply_backend_msg(
        &mut app,
        BackendMsg::Snapshot(SomadSnapshot::Workspace {
            workspace: workspace.clone(),
            projects: projects.clone(),
        }),
    );
    assert!(app.workspaces.is_empty() && app.projects.is_empty());

    // 2. Late epoch-tagged WorkspaceListed is rejected even after a second R.
    let cmds2 = handle_key(&mut app, key(KeyCode::Char('R')));
    assert!(matches!(
        cmds2.as_slice(),
        [BackendCmd::RefreshAll { epoch: 1 }]
    ));
    apply_backend_msg(
        &mut app,
        BackendMsg::WorkspaceListed {
            epoch: 0,
            workspace: workspace.clone(),
            projects: projects.clone(),
        },
    );
    assert!(app.workspaces.is_empty() && app.projects.is_empty());
    apply_backend_msg(
        &mut app,
        BackendMsg::WorkspaceListed {
            epoch: 1,
            workspace,
            projects,
        },
    );
    assert_eq!(app.workspaces.len(), 1);
    assert_eq!(app.projects.len(), 1);

    // 3. Quitting with Ctrl-C or q while an inbox archive undo is pending flushes it
    //    and records pending_archive_ids so exit waits for the ack.
    let (mut app, ..) = seeded_app();
    assert!(handle_key(&mut app, key(KeyCode::Char('e'))).is_empty());
    let quit_cmds = handle_key(&mut app, ctrl('c'));
    assert!(!app.running);
    assert!(matches!(
        quit_cmds.as_slice(),
        [BackendCmd::ApplyInboxMutation { .. }]
    ));
    assert_eq!(app.pending_archive_ids.len(), 1);
}

#[test]
fn pass10_docs_loaded_rejects_stale_epoch_and_wrong_workspace() {
    use synapse::somad::GatewayDocSummary;
    use synapse::visibility::{DocumentScope, WorkspaceDocVisibility};

    for use_state_reset in [false, true] {
        let (mut app, _, workspace_id, ..) = seeded_app();
        let doc = GatewayDocSummary {
            doc_id: synapse::ids::DocId::new_v4(),
            scope: DocumentScope::Workspace {
                workspace_id,
                folder_id: None,
                visibility: WorkspaceDocVisibility::Private {
                    owner: "owner".to_owned(),
                },
            },
            title: "PriorTitle".to_owned(),
            revision: 1,
            updated_at: ts("2026-12-29T20:00:00Z"),
            host_id: None,
            vault_id: None,
            read_only: None,
            effective_perms: None,
        };

        let first = [
            handle_key(&mut app, key(KeyCode::Char('g'))),
            handle_key(&mut app, key(KeyCode::Char('d'))),
        ]
        .concat();
        assert!(matches!(
            first.as_slice(),
            [BackendCmd::LoadDocs { epoch: 0, workspace_id: Some(id) }] if *id == workspace_id
        ));
        apply_backend_msg(
            &mut app,
            BackendMsg::DocsLoaded {
                epoch: 0,
                workspace_id: Some(workspace_id),
                mounts: vec![],
                docs: vec![doc.clone()],
                unavailable: None,
            },
        );
        assert!(render_to_string(&mut app, 120, 36, Theme::color_unicode()).contains("PriorTitle"));

        let refresh = handle_key(&mut app, key(KeyCode::Char('r')));
        assert!(matches!(
            refresh.as_slice(),
            [BackendCmd::LoadDocs { epoch: 0, workspace_id: Some(id) }] if *id == workspace_id
        ));

        if use_state_reset {
            apply_backend_msg(
                &mut app,
                BackendMsg::StateReset {
                    reason: "new principal".to_owned(),
                },
            );
        } else {
            app.apply_resync(ResyncReason::VisibilityRevoked, None);
        }
        assert_eq!(app.docs.len(), 0);
        assert!(
            !render_to_string(&mut app, 120, 36, Theme::color_unicode()).contains("PriorTitle")
        );

        // Late reply from epoch 0 is discarded (both before and after switching workspaces).
        apply_backend_msg(
            &mut app,
            BackendMsg::DocsLoaded {
                epoch: 0,
                workspace_id: Some(workspace_id),
                mounts: vec![],
                docs: vec![doc.clone()],
                unavailable: None,
            },
        );
        assert_eq!(app.docs.len(), 0);
        assert!(
            !render_to_string(&mut app, 120, 36, Theme::color_unicode()).contains("PriorTitle")
        );

        // Current epoch but mismatched workspace_id is also discarded.
        let other_ws = WorkspaceId::new_v4();
        app.active_workspace_id = Some(other_ws);
        let current_epoch = app.reset_epoch;
        apply_backend_msg(
            &mut app,
            BackendMsg::DocsLoaded {
                epoch: current_epoch,
                workspace_id: Some(workspace_id),
                mounts: vec![],
                docs: vec![doc],
                unavailable: None,
            },
        );
        assert_eq!(app.docs.len(), 0);
    }
}

#[test]
fn pass11_mismatched_workspace_snapshot_rejected_and_missing_project_blocks_write() {
    let (mut app, _, ws_id, proj_id, ..) = seeded_app();
    let other_ws_id = WorkspaceId::new_v4();
    let other_proj_id = ProjectId::new_v4();

    let mut other_ws = app.workspaces[0].clone();
    other_ws.workspace_id = other_ws_id;
    other_ws.slug = "other".to_owned();
    let mut other_proj = app.projects[0].clone();
    other_proj.workspace_id = other_ws_id;
    other_proj.project_id = other_proj_id;
    other_proj.name = "OtherProj".to_owned();

    // 1. Mismatched WorkspaceListed snapshot must not replace active workspace's projects.
    let epoch = app.reset_epoch;
    apply_backend_msg(
        &mut app,
        BackendMsg::WorkspaceListed {
            epoch,
            workspace: other_ws,
            projects: vec![other_proj.clone()],
        },
    );
    assert_eq!(app.active_workspace_id, Some(ws_id));
    assert_eq!(app.active_project_id, Some(proj_id));
    assert!(app.projects.iter().all(|p| p.project_id != other_proj_id));

    // 2. If the selected project disappears from the active workspace, active_project()
    //    must return None (never silently falling back to another project), and `c`
    //    must block issue creation.
    let mut replacement = other_proj;
    replacement.workspace_id = ws_id;
    let active_ws = app.workspaces[0].clone();
    apply_backend_msg(
        &mut app,
        BackendMsg::WorkspaceListed {
            epoch,
            workspace: active_ws,
            projects: vec![replacement],
        },
    );
    assert!(app.active_project().is_none());
    assert!(handle_key(&mut app, key(KeyCode::Char('c'))).is_empty());
    assert!(app.modal.is_none());
    assert!(
        app.status_banner
            .as_ref()
            .is_some_and(|(msg, is_err)| *is_err && msg.contains("No active project"))
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn pass12_project_lead_thread_binding_requires_authorized_session() {
    let (mut app, _, ws_id, proj_id, _, _, tid_a, _) = seeded_app();
    let tid_b = ThreadId::new_v4();
    let mut sess_b = app.sessions[0].clone();
    sess_b.session_id = SessionId::new_v4();
    sess_b.thread_id = tid_b;
    sess_b.title = "LeadBot".to_owned();
    app.sessions.push(sess_b);

    // 1. No lead_thread_id -> unmapped fallback blocks Project Chat compose.
    app.main_view = MainView::ProjectChat;
    assert!(app.active_session().is_none());
    assert!(handle_key(&mut app, key(KeyCode::Char('e'))).is_empty());
    assert!(!app.compose_active);

    // 2. lead_thread_id pointing to an unauthorized/absent thread stays blocked.
    let mut proj = app.projects[0].clone();
    proj.workspace_id = ws_id;
    proj.project_id = proj_id;
    proj.lead_thread_id = Some(ThreadId::new_v4());
    let epoch = app.reset_epoch;
    let ws = app.workspaces[0].clone();
    apply_backend_msg(
        &mut app,
        BackendMsg::WorkspaceListed {
            epoch,
            workspace: ws.clone(),
            projects: vec![proj.clone()],
        },
    );
    assert!(app.active_session().is_none());
    assert!(handle_key(&mut app, key(KeyCode::Char('e'))).is_empty());
    assert!(!app.compose_active);

    // 3. Legacy lead_thread_id without private_chat stays safely disabled (cannot target standing).
    proj.lead_thread_id = Some(tid_b);
    proj.private_chat = None;
    apply_backend_msg(
        &mut app,
        BackendMsg::WorkspaceListed {
            epoch,
            workspace: ws.clone(),
            projects: vec![proj.clone()],
        },
    );
    assert_eq!(app.active_session(), None);
    assert!(handle_key(&mut app, key(KeyCode::Char('e'))).is_empty());
    assert!(!app.compose_active);

    // 4. Verified ProjectChatBinding enables ProjectChat strictly on its private thread,
    // without polluting the standing session selector.
    let private_tid = ThreadId::new_v4();
    let private_session_id = SessionId::new_v4();
    let lead_bot_id = BotId::new_v4();
    let binding = synapse::somad::ProjectChatBinding {
        project_id: proj.project_id,
        workspace_id: ws.workspace_id,
        session_id: private_session_id,
        thread_id: private_tid,
        lead_bot_id,
        lead_bot_slug: synapse::ids::AgentSlug::parse("chief").unwrap(),
        lead_display_name: "Chief".to_owned(),
        peer_tainted: false,
        policy_generation: 1,
    };
    let private_session = SessionRecord {
        session_id: private_session_id,
        thread_id: private_tid,
        title: "soma · Chief".to_owned(),
        peer_tainted: false,
        latest_sequence: Sequence(0),
        kind: synapse::somad::SessionKind::ProjectChat {
            workspace_id: ws.workspace_id,
            project_id: proj.project_id,
            lead_bot_id,
        },
    };
    proj.private_chat = Some(binding.clone());
    proj.lead_thread_id = Some(private_tid);
    apply_backend_msg(
        &mut app,
        BackendMsg::WorkspaceListed {
            epoch,
            workspace: ws,
            projects: vec![proj],
        },
    );
    app.upsert_project_chat(binding, private_session.clone());
    let standing_count = app.sessions.len();
    apply_backend_msg(
        &mut app,
        BackendMsg::Snapshot(SomadSnapshot::Thread {
            session: private_session,
            turns: vec![],
            roster: None,
            scope_summary: None,
            live_presence: vec![],
            turn_queue: vec![],
        }),
    );
    assert_eq!(app.sessions.len(), standing_count);
    assert_eq!(app.active_session().map(|s| s.thread_id), Some(private_tid));
    assert_ne!(app.active_session().map(|s| s.thread_id), Some(tid_a));

    // Pressing Enter in AllProjects selects both the project and its private thread.
    app.main_view = MainView::Projects;
    app.projects_cursor = 0;
    let enter_cmds = handle_key(&mut app, key(KeyCode::Enter));
    assert!(enter_cmds.iter().any(|c| matches!(
        c,
        BackendCmd::SelectThread { thread_id } if *thread_id == private_tid
    )));

    // Composing and sending targets private_tid specifically.
    assert!(handle_key(&mut app, key(KeyCode::Char('e'))).is_empty());
    assert!(app.compose_active);
    handle_paste(&mut app, "hello lead");
    let send_cmds = handle_key(&mut app, ctrl('g'));
    assert!(matches!(
        send_cmds.as_slice(),
        [BackendCmd::SendChat { thread_id, text, .. }]
            if *thread_id == private_tid && text == "hello lead"
    ));

    // Pressing `r` in Project Chat subscribes to the project's private thread (private_tid),
    // NOT the ordinary chat's active_thread_id (tid_a).
    app.active_thread_id = Some(tid_a);
    let refresh_cmds = handle_key(&mut app, key(KeyCode::Char('r')));
    assert!(refresh_cmds.iter().any(|c| matches!(
        c,
        BackendCmd::SelectThread { thread_id } if *thread_id == private_tid
    )));
    assert!(!refresh_cmds.iter().any(|c| matches!(
        c,
        BackendCmd::SelectThread { thread_id } if *thread_id == tid_a
    )));

    // Pressing `n` in Project Chat does not hijack the thread subscription away from private_tid.
    assert!(handle_key(&mut app, key(KeyCode::Char('n'))).is_empty());
    assert_eq!(app.active_session().map(|s| s.thread_id), Some(private_tid));

    // Returning to ordinary Chat via `g c` restores the subscription to tid_a.
    let gc_cmds = [
        handle_key(&mut app, key(KeyCode::Char('g'))),
        handle_key(&mut app, key(KeyCode::Char('c'))),
    ]
    .concat();
    assert!(gc_cmds.iter().any(|c| matches!(
        c,
        BackendCmd::SelectThread { thread_id } if *thread_id == tid_a
    )));

    // Opening the project via command palette `:OOS Enter` subscribes to private_tid.
    handle_key(&mut app, key(KeyCode::Char(':')));
    handle_paste(&mut app, "OOS");
    let pal_cmds = handle_key(&mut app, key(KeyCode::Enter));
    assert!(pal_cmds.iter().any(|c| matches!(
        c,
        BackendCmd::SelectThread { thread_id } if *thread_id == private_tid
    )));

    // Returning to ordinary Chat via palette `:Chat Enter` subscribes back to tid_a.
    handle_key(&mut app, key(KeyCode::Char(':')));
    handle_paste(&mut app, "Chat");
    let pal_chat_cmds = handle_key(&mut app, key(KeyCode::Enter));
    assert!(pal_chat_cmds.iter().any(|c| matches!(
        c,
        BackendCmd::SelectThread { thread_id } if *thread_id == tid_a
    )));

    // Restoring Project Chat via Back (`Esc` from nav snapshot) subscribes back to private_tid.
    app.main_view = MainView::ProjectChat;
    app.push_nav_snapshot();
    app.main_view = MainView::Chat;
    let back_cmds = handle_key(&mut app, key(KeyCode::Esc));
    assert_eq!(app.main_view, MainView::ProjectChat);
    assert!(back_cmds.iter().any(|c| matches!(
        c,
        BackendCmd::SelectThread { thread_id } if *thread_id == private_tid
    )));
}
