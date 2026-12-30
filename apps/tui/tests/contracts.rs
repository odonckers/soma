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
        },
        turns: vec![],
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
        chunk_index: 0,
        text_delta: "partial ".to_owned(),
    });
    app.apply_turn_delta(&TurnDeltaFrame {
        subscription_id: synapse::ids::SubscriptionId(1),
        thread_id,
        turn_id,
        item_id,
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
