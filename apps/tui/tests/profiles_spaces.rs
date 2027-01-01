//! Regression tests covering client-facing ADR-0012 / OOS-40 contracts (`PS-05..19`).

use std::collections::BTreeSet;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use soma_tui::profiles_spaces::{BotAuxTarget, BotViewMode, SidebarRow, SidebarRowId};
use soma_tui::render::render;
use soma_tui::state::{App, FocusPane};
use soma_tui::theme::Theme;
use synapse::handshake::Capability;
use synapse::ids::{
    BotId, CommandId, DaemonName, HostId, IssueId, ItemId, QualifiedAddress, RunId, SquadId,
    ThreadId, Timestamp, WorkspaceId,
};
use synapse::somad::{
    BotInspectorSnapshotData, BotRoleWire, BotWorkload, CatalogAvailability, CatalogBotEntry,
    CatalogCounts, CatalogHostEntry, CatalogSpaceEntry, CatalogSquadEntry, CatalogWorkspaceEntry,
    CostStatusWire, DelegationGraph, EffectiveBotTierWire, EngramHealthStatus, FavoriteBotEntry,
    HostQualifiedId, InspectorCostUsage, InspectorSelection, IntakePolicyWire, ProfileSummary,
    RoutingReceipt, RoutingReceiptStatus, SomadEvent, SomadSnapshot, SpacePlacementHint,
    SpacePlacementKind, SquadMode,
};
use synapse::visibility::ContactVisibility;
use uuid::Uuid;

fn ts() -> Timestamp {
    Timestamp::parse("2027-01-01T12:00:00Z").expect("valid timestamp")
}

fn uuid_n(n: u128) -> Uuid {
    Uuid::from_u128(0x0195_0000_0000_7000_8000_0000_0000_0000 | n)
}

#[allow(clippy::too_many_arguments)]
fn make_bot(
    host_id: HostId,
    bot_id: BotId,
    name: &str,
    daemon: &str,
    role: BotRoleWire,
    direct_chat_allowed: bool,
    availability: CatalogAvailability,
    waiting_count: u32,
    in_progress_count: u32,
    space_placements: Vec<SpacePlacementHint>,
) -> CatalogBotEntry {
    CatalogBotEntry {
        host_id,
        bot_id,
        address: QualifiedAddress::parse(&format!("{name}@{daemon}")).expect("addr"),
        display_name: name.to_string(),
        visibility: ContactVisibility::Public,
        squad_ids: Vec::new(),
        space_placements,
        availability,
        workload: BotWorkload::Idle,
        bot_role: role,
        direct_chat_allowed,
        waiting_count,
        in_progress_count,
        max_waiting: if role == BotRoleWire::Worker {
            Some(5)
        } else {
            None
        },
        max_in_progress: if role == BotRoleWire::Worker {
            Some(3)
        } else {
            None
        },
        avatar_cue: None,
        bio: None,
        effective_tier: EffectiveBotTierWire::Chat,
        effective_actions: BTreeSet::new(),
        ask_before: BTreeSet::new(),
        capabilities: BTreeSet::new(),
        policy_generation: 12,
    }
}

#[allow(clippy::too_many_lines)]
fn make_fixture() -> (
    App,
    HostId,
    HostId,
    Uuid,
    Uuid,
    Uuid,
    BotId,
    BotId,
    BotId,
    BotId,
    SquadId,
) {
    let mut app = App::new(
        "owen".to_string(),
        "soma@local".to_string(),
        "unix".to_string(),
        100,
    );
    app.negotiated_capabilities
        .insert(Capability::ProfilesSpaces);

    let local_host = HostId::from_uuid(uuid_n(0xa001));
    let peer_host = HostId::from_uuid(uuid_n(0xa002));
    let work_profile = uuid_n(0x0101);
    let personal_profile = uuid_n(0x0102);
    let acme_space = uuid_n(0x0201);
    let personal_space = uuid_n(0x0202);
    let ws_oos = WorkspaceId::from_uuid(uuid_n(0xb001));
    let squad_id = SquadId::from_uuid(uuid_n(0x0301));

    let clara = BotId::from_uuid(uuid_n(0x0011));
    let kit = BotId::from_uuid(uuid_n(0x0012));
    let vex = BotId::from_uuid(uuid_n(0x0013));
    let eggbot = BotId::from_uuid(uuid_n(0x0014));

    app.ps.local_host_id = Some(local_host);
    app.ps.profiles = vec![
        ProfileSummary {
            profile_id: work_profile,
            slug: "work".to_string(),
            display_name: "Work".to_string(),
            cue: "WK".to_string(),
            accent_token: Some("cobalt".to_string()),
            layout_revision: 7,
            policy_generation: 12,
        },
        ProfileSummary {
            profile_id: personal_profile,
            slug: "personal".to_string(),
            display_name: "Personal".to_string(),
            cue: "PR".to_string(),
            accent_token: None,
            layout_revision: 1,
            policy_generation: 12,
        },
    ];
    app.ps.active_profile_id = Some(work_profile);
    app.ps.catalog.profile_id = Some(work_profile);

    let hosts = vec![
        CatalogHostEntry {
            host_id: local_host,
            daemon_name: DaemonName::parse("soma-local").unwrap(),
            availability: CatalogAvailability::Online,
            engram_status: EngramHealthStatus::Online,
            policy_generation: 12,
        },
        CatalogHostEntry {
            host_id: peer_host,
            daemon_name: DaemonName::parse("acme-nas").unwrap(),
            availability: CatalogAvailability::Online,
            engram_status: EngramHealthStatus::Online,
            policy_generation: 12,
        },
    ];
    let workspaces = vec![
        CatalogWorkspaceEntry {
            host_id: local_host,
            workspace_id: ws_oos,
            slug: "oos".to_string(),
            display_name: "OOS".to_string(),
            revision: 1,
        },
        CatalogWorkspaceEntry {
            host_id: local_host,
            workspace_id: WorkspaceId::from_uuid(uuid_n(0xb002)),
            slug: "infra".to_string(),
            display_name: "Infra".to_string(),
            revision: 1,
        },
    ];
    let spaces = vec![
        CatalogSpaceEntry {
            profile_id: work_profile,
            space_id: acme_space,
            name: "Acme Core".to_string(),
            cue: "AC".to_string(),
            accent_token: Some("cobalt".to_string()),
            sort_order: 0,
            layout_revision: 7,
            source_host_ids: vec![local_host, peer_host],
            visible_counts: CatalogCounts {
                bots: 4,
                squads: 1,
                vaults: 0,
            },
        },
        CatalogSpaceEntry {
            profile_id: personal_profile,
            space_id: personal_space,
            name: "Home".to_string(),
            cue: "HM".to_string(),
            accent_token: None,
            sort_order: 0,
            layout_revision: 1,
            source_host_ids: vec![local_host],
            visible_counts: CatalogCounts::default(),
        },
    ];
    let squads = vec![
        CatalogSquadEntry {
            host_id: local_host,
            squad_id,
            name: "Soma Core".to_string(),
            mode: SquadMode::Leader,
            visible_lead_bot_id: Some(HostQualifiedId {
                host_id: local_host,
                resource_id: clara.0,
            }),
            visible_member_bot_ids: vec![
                HostQualifiedId {
                    host_id: local_host,
                    resource_id: kit.0,
                },
                HostQualifiedId {
                    host_id: local_host,
                    resource_id: vex.0,
                },
            ],
            space_placements: Vec::new(),
            policy_generation: 12,
        },
        // Empty folder MUST be hidden (zero existence oracle).
        CatalogSquadEntry {
            host_id: local_host,
            squad_id: SquadId::from_uuid(uuid_n(0x0399)),
            name: "Secret Empty Squad".to_string(),
            mode: SquadMode::Direct,
            visible_lead_bot_id: None,
            visible_member_bot_ids: Vec::new(),
            space_placements: Vec::new(),
            policy_generation: 12,
        },
    ];
    let bots = vec![
        make_bot(
            local_host,
            clara,
            "clara",
            "soma-local",
            BotRoleWire::Lead,
            true,
            CatalogAvailability::Online,
            1,
            1,
            vec![SpacePlacementHint {
                profile_id: work_profile,
                space_id: acme_space,
                placement: SpacePlacementKind::TeamFolder,
                sort_order: 0,
                collapsed_default: Some(false),
            }],
        ),
        make_bot(
            local_host,
            kit,
            "kit",
            "soma-local",
            BotRoleWire::Worker,
            true,
            CatalogAvailability::Online,
            1,
            1,
            vec![SpacePlacementHint {
                profile_id: work_profile,
                space_id: acme_space,
                placement: SpacePlacementKind::TeamFolder,
                sort_order: 10,
                collapsed_default: Some(false),
            }],
        ),
        make_bot(
            local_host,
            vex,
            "vex",
            "soma-local",
            BotRoleWire::Worker,
            false,
            CatalogAvailability::Online,
            1,
            0,
            vec![SpacePlacementHint {
                profile_id: work_profile,
                space_id: acme_space,
                placement: SpacePlacementKind::TeamFolder,
                sort_order: 20,
                collapsed_default: Some(false),
            }],
        ),
        make_bot(
            peer_host,
            eggbot,
            "dr-eggbot",
            "acme-nas",
            BotRoleWire::Worker,
            true,
            CatalogAvailability::Online,
            0,
            0,
            vec![SpacePlacementHint {
                profile_id: work_profile,
                space_id: acme_space,
                placement: SpacePlacementKind::Standalone,
                sort_order: 20,
                collapsed_default: Some(false),
            }],
        ),
    ];

    app.apply_snapshot(SomadSnapshot::Catalog {
        catalog_revision: 1041,
        hosts,
        workspaces,
        spaces,
        squads,
        bots,
        vaults: Vec::new(),
        profile_id: Some(work_profile),
        layout_revision: 7,
        favorites: Vec::new(),
    });
    app.ps.workspaces_by_host.insert(local_host, ws_oos);
    app.ps.catalog.favorites.push(FavoriteBotEntry {
        profile_id: work_profile,
        target_host_id: peer_host,
        bot_id: eggbot,
        bot_display_name: "dr-eggbot".to_string(),
        daemon_name: DaemonName::parse("acme-nas").unwrap(),
        sort_order: 0,
    });
    app.ps.fence.known_policy_generation.insert(local_host, 12);
    app.ps.fence.known_policy_generation.insert(peer_host, 12);

    (
        app,
        local_host,
        peer_host,
        work_profile,
        personal_profile,
        acme_space,
        clara,
        kit,
        vex,
        eggbot,
        squad_id,
    )
}

#[test]
fn ps05_lead_pinned_first_empty_folder_hidden_and_folder_toggle_only() {
    let (mut app, local_host, _peer_host, _wp, _pp, _as, clara, kit, vex, _egg, squad_id) =
        make_fixture();
    let rows = app.ps.build_sidebar_rows("oos");

    // Empty folder must be omitted completely.
    assert!(
        !rows.iter().any(
            |r| matches!(r, SidebarRow::TeamFolder { name, .. } if name == "Secret Empty Squad")
        )
    );

    // Lead bot clara pinned at index 0 inside expanded Soma Core folder.
    let folder_idx = rows
        .iter()
        .position(|r| matches!(r, SidebarRow::TeamFolder { squad_id: sid, .. } if *sid == squad_id))
        .expect("Soma Core folder present");
    match &rows[folder_idx + 1] {
        SidebarRow::Bot { entry, is_lead, .. } => {
            assert_eq!(entry.bot_id, clara);
            assert!(*is_lead);
        }
        other => panic!("expected lead bot first, got {other:?}"),
    }
    assert!(matches!(&rows[folder_idx + 2], SidebarRow::Bot { entry, .. } if entry.bot_id == kit));
    assert!(matches!(&rows[folder_idx + 3], SidebarRow::Bot { entry, .. } if entry.bot_id == vex));

    // Toggling folder strictly folds/expands without changing open_bot.
    app.ps.open_bot = Some((local_host, kit));
    assert!(app.ps.toggle_folder(local_host, squad_id));
    let collapsed_rows = app.ps.build_sidebar_rows("oos");
    assert_eq!(app.ps.open_bot, Some((local_host, kit)));
    assert!(
        !collapsed_rows
            .iter()
            .any(|r| matches!(r, SidebarRow::Bot { in_folder: Some(sid), .. } if *sid == squad_id))
    );
    assert!(!app.ps.toggle_folder(local_host, squad_id));
}

#[test]
fn ps06_ps19_five_step_revocation_fence_selective_purge_and_focus_fallback() {
    let (mut app, local_host, peer_host, _wp, _pp, _as, clara, kit, vex, eggbot, _sq) =
        make_fixture();
    let private_thread = ThreadId::from_uuid(uuid_n(0x9991));
    let prev_rows = app.ps.build_sidebar_rows("oos");
    app.ps.focused_row_id = Some(SidebarRowId::Bot {
        host_id: local_host,
        bot_id: clara,
    });

    // Step 1 & 2: Begin revocation — bump client_fence_epoch (NOT policy_generation),
    // immediately hide unverified rows/receipts/assignments, suspend sends.
    let stale_epoch = app.ps.fence.client_fence_epoch;
    let new_epoch = app
        .ps
        .fence
        .begin_revocation(app.ps.catalog.bots.keys().copied(), [private_thread]);
    assert_eq!(new_epoch, stale_epoch + 1);
    assert!(app.ps.fence.quarantine_active);
    assert!(app.ps.fence.sends_suspended);
    assert!(app.ps.fence.receipts_hidden);
    assert!(app.ps.fence.team_assignments_hidden);
    assert_eq!(app.ps.fence.known_policy_generation[&peer_host], 12);
    // Quarantined sidebar hides all bots & Favorites immediately.
    let hidden_rows = app.ps.build_sidebar_rows("oos");
    assert_eq!(hidden_rows.len(), 1); // only SpaceHeading remains

    // Delayed reply stamped at stale_epoch is rejected.
    assert!(!app.ps.fence.accepts(stale_epoch));
    assert!(!app.ps.fence.accept_resnapshot(stale_epoch, &[], &[]));

    // Step 3: Fresh resnapshot omits dr-eggbot (revoked) and private_thread (unlisted).
    let hosts: Vec<_> = app.ps.catalog.hosts.values().cloned().collect();
    let visible = vec![(local_host, kit), (local_host, vex)];
    assert!(app.ps.fence.accept_resnapshot(new_epoch, &hosts, &visible));
    // Unlisted private_thread stays quarantined with sends suspended until exact check.
    assert!(app.ps.fence.is_thread_quarantined(private_thread));
    assert!(app.ps.fence.sends_suspended);

    // Step 4: Exact revalidation confirms private_thread IS STILL AUTHORIZED,
    // while peer dr-eggbot and clara are confirmed revoked.
    assert!(
        app.ps
            .fence
            .record_thread_revalidation(new_epoch, private_thread, true)
    );
    assert!(
        app.ps
            .fence
            .record_bot_revalidation(new_epoch, peer_host, eggbot, false)
    );
    assert!(
        app.ps
            .fence
            .record_bot_revalidation(new_epoch, local_host, clara, false)
    );
    assert!(!app.ps.fence.sends_suspended);

    // Step 5: Selective purge returns ONLY confirmed-revoked targets (private_thread preserved!).
    let (revoked_bots, revoked_threads) = app.ps.fence.take_confirmed_revoked();
    assert!(revoked_bots.contains(&(peer_host, eggbot)));
    assert!(revoked_bots.contains(&(local_host, clara)));
    assert!(!revoked_threads.contains(&private_thread));

    // Remove revoked bots and verify focus falls back from clara -> next sibling (kit).
    app.ps.catalog.bots.remove(&(peer_host, eggbot));
    app.ps.catalog.bots.remove(&(local_host, clara));
    let new_rows = app.ps.build_sidebar_rows("oos");
    let next_focus = app.ps.restore_focus_after_update(&prev_rows, &new_rows);
    assert_eq!(
        next_focus,
        Some(SidebarRowId::Bot {
            host_id: local_host,
            bot_id: kit,
        })
    );
}

#[test]
fn ps07_ps09_workspace_switch_preserves_profile_space_and_profile_switch_clears_favorites() {
    let (mut app, local_host, _peer_host, work_profile, personal_profile, acme_space, ..) =
        make_fixture();
    let ws_infra = WorkspaceId::from_uuid(uuid_n(0xb002));
    app.ps.switch_workspace(local_host, ws_infra);
    assert_eq!(app.ps.active_profile_id, Some(work_profile));
    assert_eq!(app.ps.active_space_id, Some(acme_space));
    assert_eq!(app.ps.workspaces_by_host.get(&local_host), Some(&ws_infra));

    // Favorites visible under Work.
    assert_eq!(app.ps.active_favorites().len(), 1);
    // Switching to Personal MUST immediately clear Work Favorites and receipts.
    app.ps.switch_profile(personal_profile);
    assert_eq!(app.ps.active_profile_id, Some(personal_profile));
    assert_eq!(app.ps.active_favorites(), Vec::<&FavoriteBotEntry>::new());
    assert_eq!(app.ps.routing_receipts, Vec::<RoutingReceipt>::new());
}

#[test]
fn ps12_ps13_ps16_four_bot_modes_selection_gen_and_unreported_cost() {
    let (mut app, local_host, _peer, work_profile, _pp, _as, clara, kit, vex, _egg, _sq) =
        make_fixture();

    // Mode 1: Worker + direct chat
    assert_eq!(
        app.ps.open_bot_fresh(local_host, kit),
        Some(BotViewMode::WorkerDirectChat)
    );
    assert_eq!(app.ps.aux_cursor_row, Some(BotAuxTarget::MainChat));
    let gen1 = app.ps.bot_inspector.active_selection_generation;

    // Mode 2: Worker + no direct chat (omits Main chat)
    assert_eq!(
        app.ps.open_bot_fresh(local_host, vex),
        Some(BotViewMode::WorkerNoChat)
    );
    assert_eq!(app.ps.aux_cursor_row, None);

    // Mode 3a: Lead + direct chat
    assert_eq!(
        app.ps.open_bot_fresh(local_host, clara),
        Some(BotViewMode::LeadDirectChat)
    );
    assert_eq!(app.ps.aux_cursor_row, Some(BotAuxTarget::MainChat));
    let gen3 = app.ps.bot_inspector.active_selection_generation;
    assert!(gen3 > gen1);

    // Delayed gen1 BotInspectorUpdated event is dropped cleanly.
    let stale_snap = BotInspectorSnapshotData {
        profile_id: work_profile,
        target_host_id: local_host,
        bot_id: kit,
        bot_role: BotRoleWire::Worker,
        direct_chat_allowed: true,
        selection_generation: gen1,
        selection: InspectorSelection::MainThread { thread_id: None },
        main_thread_binding: None,
        active_run_id: Some(RunId::from_uuid(uuid_n(0x940))),
        cost_usage: InspectorCostUsage {
            cost_status: CostStatusWire::Reported,
            amount_micros: Some(140_000),
            input_tokens: 18_200,
            output_tokens: 4_100,
        },
        activity: Vec::new(),
        up_next: vec![IssueId::from_uuid(uuid_n(0x840))],
        active_schedules: Vec::new(),
        delegation_graph: DelegationGraph::default(),
        evaluated_epochs: std::collections::BTreeMap::default(),
    };
    assert!(
        !app.ps
            .bot_inspector
            .apply_event(&SomadEvent::BotInspectorUpdated {
                snapshot: Box::new(stale_snap),
            })
    );

    // Unreported cost != $0.00
    let unreported = InspectorCostUsage {
        cost_status: CostStatusWire::Unreported,
        amount_micros: None,
        input_tokens: 0,
        output_tokens: 0,
    };
    assert_eq!(
        soma_tui::profiles_spaces::ProfilesSpacesState::format_cost_usage(&unreported),
        "unavailable (provider-unreported)"
    );
    let zero_reported = InspectorCostUsage {
        cost_status: CostStatusWire::Reported,
        amount_micros: Some(0),
        input_tokens: 10,
        output_tokens: 5,
    };
    assert!(
        soma_tui::profiles_spaces::ProfilesSpacesState::format_cost_usage(&zero_reported)
            .starts_with("$0.00")
    );
}

#[test]
fn ps18_routing_receipt_chip_hides_revoked_metadata() {
    let receipt = RoutingReceipt {
        receipt_id: uuid_n(0x1201),
        command_id: CommandId::from_client(uuid_n(0x1301)).expect("cmd"),
        profile_id: uuid_n(0x0101),
        lead_bot_id: BotId::from_uuid(uuid_n(0x0011)),
        message_id: ItemId::from_uuid(uuid_n(0x1101)),
        routing_revision: 1,
        session_kind: "internal_routing_thread".to_string(),
        internal_thread_id: None,
        intake_policy_applied: IntakePolicyWire::TriageOnly,
        project_id: None,
        project_label: Some("SecretProj".to_string()),
        task_id: None,
        target_bot_id: None,
        status: RoutingReceiptStatus::PendingProject,
        created_at: ts(),
        updated_at: ts(),
    };
    let visible = soma_tui::profiles_spaces::ProfilesSpacesState::format_routing_receipt_chip(
        &receipt, false,
    );
    assert!(visible.contains("SecretProj"));
    assert!(visible.contains("pending_project"));

    let hidden =
        soma_tui::profiles_spaces::ProfilesSpacesState::format_routing_receipt_chip(&receipt, true);
    assert_eq!(hidden, "[Routing unavailable]");
    assert!(!hidden.contains("SecretProj"));
}

#[test]
fn ps08_tui_pty_render_dividers_nocolor_and_breakpoints() {
    let (mut app, _local, _peer, ..) = make_fixture();
    app.focus = FocusPane::Sidebar;
    let theme_ascii = Theme::no_color_ascii();

    for (cols, rows) in [(120, 36), (80, 24), (60, 16)] {
        app.cols = cols;
        app.rows = rows;
        let backend = TestBackend::new(cols, rows);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal
            .draw(|f| render(f, &mut app, theme_ascii))
            .expect("draw");
        let buf = terminal.backend().buffer();
        let line0: String = (0..cols).map(|x| buf[(x, 0)].symbol()).collect();
        let line1: String = (0..cols).map(|x| buf[(x, 1)].symbol()).collect();
        if cols == 120 && rows == 36 {
            // Exact dividers at 1-based columns 23 and 78 (0-based 22 and 77).
            assert_eq!(&line0[22..23], "|", "divider col 23 missing: {line0}");
            assert_eq!(&line0[77..78], "|", "divider col 78 missing: {line0}");
            assert_eq!(&line1[22..23], "+", "header cross col 23 missing: {line1}");
            assert_eq!(&line1[77..78], "+", "header cross col 78 missing: {line1}");
        }
        // Space heading cue and ASCII lead marker rendered cleanly.
        let full: String = (0..rows)
            .map(|y| (0..cols).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        if cols == 120 {
            assert!(
                full.contains("[AC] Acme Core"),
                "missing Space cue:\n{full}"
            );
            assert!(full.contains("[lead]"), "missing ASCII lead cue:\n{full}");
            assert!(
                full.contains("Sp: [AC] | HM"),
                "missing Space rail:\n{full}"
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
#[test]
fn vex_review_all_seven_findings_fixed() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use soma_tui::apply_backend_msg;
    use soma_tui::client::BackendMsg;
    use soma_tui::input::handle_key;
    use soma_tui::state::{DraftKey, MainView};
    use synapse::ids::{Sequence, SessionId};
    use synapse::replay::ResyncReason;
    use synapse::somad::PlacementDeltaEntry;

    let (mut app, local, peer, work, _, acme, clara, kit, vex, egg, squad) = make_fixture();

    // Finding 3: Snapshot ingestion preserves profile_id, layout_revision, and favorites.
    let c = app.ps.catalog.clone();
    let mut fresh = App::new("owen", "soma@local", "unix", 100);
    fresh
        .negotiated_capabilities
        .insert(Capability::ProfilesSpaces);
    apply_backend_msg(
        &mut fresh,
        BackendMsg::Snapshot(SomadSnapshot::Catalog {
            catalog_revision: c.catalog_revision,
            profile_id: Some(work),
            layout_revision: 7,
            favorites: c.favorites,
            hosts: c.hosts.into_values().collect(),
            workspaces: c.workspaces,
            spaces: c.spaces,
            squads: c.squads.into_values().collect(),
            bots: c.bots.into_values().collect(),
            vaults: vec![],
        }),
    );
    assert_eq!(fresh.ps.active_profile_id, Some(work));
    assert_eq!(fresh.ps.catalog.profile_id, Some(work));
    assert_eq!(fresh.ps.catalog.layout_revision, 7);
    assert_eq!(fresh.ps.catalog.favorites.len(), 1);

    // Finding 7: Removing last folder member vex falls back to previous sibling kit.
    app.focus = FocusPane::Sidebar;
    let rows = app.ps.build_sidebar_rows("oos");
    let mut focus = app.ps.clone();
    focus.focused_row_id = Some(SidebarRowId::Bot {
        host_id: local,
        bot_id: vex,
    });
    focus.catalog.bots.remove(&(local, vex));
    let updated = focus.build_sidebar_rows("oos");
    let fallback = focus.restore_focus_after_update(&rows, &updated);
    assert_eq!(
        fallback,
        Some(SidebarRowId::Bot {
            host_id: local,
            bot_id: kit,
        })
    );

    // Finding 5: All 4 Bot View modes render distinct 120x36 frames.
    let (mut viewer, ..) = make_fixture();
    viewer.cols = 120;
    viewer.rows = 36;
    let mut terminal = Terminal::new(TestBackend::new(120, 36)).unwrap();
    let mut frames = Vec::new();
    for (bot, chat) in [(kit, true), (vex, false), (clara, true), (clara, false)] {
        viewer
            .ps
            .catalog
            .bots
            .get_mut(&(local, bot))
            .unwrap()
            .direct_chat_allowed = chat;
        viewer.ps.open_bot_fresh(local, bot).unwrap();
        viewer.main_view = MainView::BotView;
        terminal
            .draw(|f| render(f, &mut viewer, Theme::no_color_ascii()))
            .unwrap();
        let frame = terminal.backend().buffer().clone();
        if !frames.contains(&frame) {
            frames.push(frame);
        }
    }
    assert_eq!(
        frames.len(),
        4,
        "expected 4 distinct Bot View 120x36 frames"
    );

    // Finding 4: Enter on TeamFolder strictly folds/expands; never opens Docs or leaves Sidebar.
    app.sidebar_cursor = rows
        .iter()
        .position(|r| matches!(r, SidebarRow::TeamFolder { .. }))
        .unwrap();
    let initial_view = app.main_view;
    handle_key(&mut app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.main_view, initial_view);
    assert!(app.ps.collapsed_folders.contains(&(local, squad)));
    assert_eq!(app.focus, FocusPane::Sidebar);

    // Finding 6: CatalogUpdated moving kit to Standalone renders kit with in_folder = None.
    apply_backend_msg(
        &mut app,
        BackendMsg::Event {
            sequence: Sequence(1042),
            event: SomadEvent::CatalogUpdated {
                host_id: local,
                policy_generation: 12,
                issuer_host_id: Some(local),
                profile_id: Some(work),
                space_id: Some(acme),
                layout_revision: Some(8),
                favorites: None,
                spaces: None,
                host: None,
                bot: None,
                squad: None,
                vault: None,
                changed: vec![PlacementDeltaEntry {
                    target_host_id: local,
                    bot_id: Some(kit),
                    squad_id: None,
                    placement: SpacePlacementKind::Standalone,
                    sort_order: 10,
                    collapsed_default: None,
                }],
            },
        },
    );
    let kit_row = app
        .ps
        .build_sidebar_rows("oos")
        .into_iter()
        .find_map(|r| match r {
            SidebarRow::Bot {
                entry, in_folder, ..
            } if entry.bot_id == kit => Some(in_folder),
            _ => None,
        })
        .expect("kit visible");
    assert_eq!(kit_row, None, "standalone kit must not stay inside folder");

    // Finding 1: VisibilityRevoked preserves draft, hides peer, bumps fence, suspends sends,
    // emits ResubscribeCatalog + RevalidateThread, and drops post-resync unverified receipt.
    let key = DraftKey {
        account_id: "owen".into(),
        profile_id: Some(work),
        host_id: local,
        workspace_id: WorkspaceId::from_uuid(uuid_n(0xb001)),
        session_id: SessionId::from_uuid(uuid_n(0x9990)),
        thread_id: ThreadId::from_uuid(uuid_n(0x9991)),
    };
    app.drafts.insert(key, "private".into());
    let commands = apply_backend_msg(
        &mut app,
        BackendMsg::Resync {
            reason: ResyncReason::VisibilityRevoked,
            high_water: Some(Sequence(1043)),
        },
    );
    assert_eq!(app.drafts.len(), 1, "draft must survive until revalidation");
    assert!(
        !app.ps.build_sidebar_rows("oos").iter().any(
            |r| matches!(r, SidebarRow::Bot { entry, .. } if entry.host_id == peer && entry.bot_id == egg)
        ),
        "peer bot must be hidden immediately"
    );
    assert_eq!(app.ps.fence.client_fence_epoch, 1);
    assert!(app.ps.fence.sends_suspended);
    assert!(
        commands.len() >= 2,
        "must emit resubscribe + revalidate commands"
    );

    let receipt = RoutingReceipt {
        receipt_id: uuid_n(0x1201),
        command_id: CommandId::from_client(uuid_n(0x1301)).expect("cmd"),
        profile_id: work,
        lead_bot_id: clara,
        message_id: ItemId::from_uuid(uuid_n(0x1101)),
        routing_revision: 1,
        session_kind: "internal_routing_thread".to_string(),
        internal_thread_id: None,
        intake_policy_applied: IntakePolicyWire::TriageOnly,
        project_id: None,
        project_label: Some("SecretProj".to_string()),
        task_id: None,
        target_bot_id: None,
        status: RoutingReceiptStatus::PendingProject,
        created_at: ts(),
        updated_at: ts(),
    };
    apply_backend_msg(
        &mut app,
        BackendMsg::Event {
            sequence: Sequence(1044),
            event: SomadEvent::RoutingReceiptUpdated { receipt },
        },
    );
    assert!(
        app.ps.routing_receipts.is_empty(),
        "post-resync unverified receipt must not be cached"
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn vex_recheck_findings_fixed() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use soma_tui::apply_backend_msg;
    use soma_tui::client::{BackendCmd, BackendMsg};
    use soma_tui::input::handle_key;
    use soma_tui::state::{DraftKey, MainView};
    use synapse::ids::{Sequence, SessionId};
    use synapse::replay::ResyncReason;

    let (mut app, local, peer, work, _personal, _acme, _clara, kit, vex, egg, _squad) =
        make_fixture();
    let tid = ThreadId::from_uuid(uuid_n(0x9991));
    let key = DraftKey {
        account_id: "owen".into(),
        profile_id: Some(work),
        host_id: local,
        workspace_id: WorkspaceId::from_uuid(uuid_n(0xb001)),
        session_id: SessionId::from_uuid(uuid_n(0x9990)),
        thread_id: tid,
    };
    app.drafts.insert(key, "secret-draft".into());

    // Finding 1 & 2: Revocation hides draft, blocks Ctrl-G send, and unresolved (timeout)
    // leaves draft intact and sends suspended.
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::Resync {
            reason: ResyncReason::VisibilityRevoked,
            high_water: Some(Sequence(2000)),
        },
    );
    let epoch = app.ps.fence.client_fence_epoch;
    assert!(app.is_active_draft_quarantined());
    assert_eq!(app.current_draft(), "");
    app.compose_active = true;
    let send_cmds = handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('g'), KeyModifiers::CONTROL),
    );
    assert!(
        !send_cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::SendChat { .. })),
        "SendChat must be blocked while quarantined"
    );

    // Timeout (`authorized: None`) MUST NOT delete the draft or clear quarantine.
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::ThreadRevalidated {
            fence_epoch: epoch,
            thread_id: tid,
            authorized: None,
        },
    );
    assert_eq!(app.drafts.len(), 1);
    assert!(app.ps.fence.is_thread_quarantined(tid));
    assert!(app.ps.fence.sends_suspended);

    // Finding 8: Resnapshot omitting peer eggbot emits RevalidateBot so recovery never stalls.
    let hosts: Vec<_> = app.ps.catalog.hosts.values().cloned().collect();
    let bots: Vec<_> = app
        .ps
        .catalog
        .bots
        .values()
        .filter(|b| b.bot_id != egg)
        .cloned()
        .collect();
    let workspaces = app.ps.catalog.workspaces.clone();
    let spaces = app.ps.catalog.spaces.clone();
    let squads: Vec<_> = app.ps.catalog.squads.values().cloned().collect();
    let followups = apply_backend_msg(
        &mut app,
        BackendMsg::CatalogResnapshot {
            fence_epoch: epoch,
            snapshot: SomadSnapshot::Catalog {
                catalog_revision: 2001,
                profile_id: Some(work),
                layout_revision: 7,
                hosts,
                workspaces,
                favorites: Vec::new(),
                spaces,
                squads,
                bots,
                vaults: Vec::new(),
            },
        },
    );
    assert!(
        followups
            .iter()
            .any(|c| matches!(c, BackendCmd::RevalidateBot { host_id, bot_id, .. } if *host_id == peer && *bot_id == egg)),
        "expected RevalidateBot for absent peer bot"
    );

    // Finding 3: StateReset clears all Profiles/Spaces/Catalog state.
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::StateReset {
            reason: "identity changed".into(),
        },
    );
    assert!(app.ps.catalog.bots.is_empty());
    assert_eq!(app.ps.catalog.favorites, Vec::<FavoriteBotEntry>::new());
    assert_eq!(app.ps.profiles, Vec::<ProfileSummary>::new());

    // Finding 4: Opening a bot then switching to Inbox renders Inbox, NOT the bot view.
    let (mut app2, local2, peer2, ..) = make_fixture();
    app2.cols = 120;
    app2.rows = 36;
    app2.ps.open_bot_fresh(local2, kit);
    app2.main_view = MainView::Inbox;
    let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();
    term.draw(|f| render(f, &mut app2, Theme::no_color_ascii()))
        .unwrap();
    let full: String = (0..36)
        .map(|y| {
            (0..120)
                .map(|x| term.backend().buffer()[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        full.contains("All caught up"),
        "expected Inbox content, not BotView:\n{full}"
    );

    // Finding 9: Live CatalogEntryRemoved automatically restores focus to sibling kit.
    app2.ps.focused_row_id = Some(SidebarRowId::Bot {
        host_id: local2,
        bot_id: vex,
    });
    let _ = apply_backend_msg(
        &mut app2,
        BackendMsg::Event {
            sequence: Sequence(2005),
            event: SomadEvent::CatalogEntryRemoved {
                host_id: local2,
                policy_generation: 13,
                bot_id: Some(vex),
                squad_id: None,
                vault_id: None,
            },
        },
    );
    assert_eq!(
        app2.ps.focused_row_id,
        Some(SidebarRowId::Bot {
            host_id: local2,
            bot_id: kit,
        })
    );

    // Finding 10: Node Panel filters bots strictly to the opened host.
    app2.ps.open_node_panel_host = Some(peer2);
    app2.main_view = MainView::NodePanel;
    term.draw(|f| render(f, &mut app2, Theme::no_color_ascii()))
        .unwrap();
    let panel: String = (0..36)
        .map(|y| {
            (23..77)
                .map(|x| term.backend().buffer()[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(panel.contains("dr-eggbot"), "peer bot missing:\n{panel}");
    assert!(
        !panel.contains("kit "),
        "local bot leaked into peer Node Panel:\n{panel}"
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn vex_third_review_findings_fixed() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use soma_tui::apply_backend_msg;
    use soma_tui::client::{BackendCmd, BackendMsg};
    use soma_tui::input::handle_key;
    use soma_tui::state::{DeliveryState, DraftKey, MainView};
    use synapse::ids::{Sequence, SessionId};
    use synapse::replay::ResyncReason;
    use synapse::somad::{SessionKind, SessionRecord};

    let (mut app, local, peer, work, _personal, _acme, _clara, kit, vex, _egg, _squad) =
        make_fixture();
    let priv_session = SessionId::from_uuid(uuid_n(0x9990));
    let priv_thread = ThreadId::from_uuid(uuid_n(0x9991));
    app.sessions.push(SessionRecord {
        session_id: priv_session,
        thread_id: priv_thread,
        kind: SessionKind::Standing {
            bot_id: Some(BotId::from_uuid(uuid_n(0x0099))),
        },
        title: "Private".to_string(),
        peer_tainted: false,
        latest_sequence: Sequence(1),
    });
    app.active_thread_id = Some(priv_thread);
    let priv_key = DraftKey {
        account_id: "owen".into(),
        profile_id: Some(work),
        host_id: local,
        workspace_id: WorkspaceId::from_uuid(uuid_n(0xb001)),
        session_id: priv_session,
        thread_id: priv_thread,
    };
    app.drafts.insert(priv_key.clone(), "DRAFT_TOKEN".into());

    // Finding 1: Opening Kit without verified main_thread_binding MUST NOT compose or send
    // to the unrelated private thread.
    app.ps.open_bot_fresh(local, kit);
    app.main_view = MainView::BotView;
    app.focus = FocusPane::Main;
    assert_eq!(app.current_draft_key(), None);
    handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
    );
    assert!(!app.compose_active);
    let cmds = handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('g'), KeyModifiers::CONTROL),
    );
    assert!(
        !cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::SendChat { .. }))
    );
    assert_eq!(
        app.drafts.get(&priv_key).map(String::as_str),
        Some("DRAFT_TOKEN")
    );

    // Finding 2 & 3 & 8: Quarantine blocks edits, blocks retry 'r', hides open BotView/NodePanel,
    // and bumps reset_epoch so fresh epoch-1 snapshots are accepted.
    app.main_view = MainView::Chat;
    app.deliveries.insert(
        priv_key.clone(),
        DeliveryState::Unknown {
            command_id: CommandId::from_client(uuid_n(0x7777)).expect("cmd"),
            text: "DRAFT_TOKEN".into(),
            sent_after_seq: Sequence(1),
            message: "timeout".into(),
        },
    );
    let old_reset_epoch = app.reset_epoch;
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::Resync {
            reason: ResyncReason::VisibilityRevoked,
            high_water: Some(Sequence(2050)),
        },
    );
    assert_eq!(app.reset_epoch, old_reset_epoch + 1);
    app.compose_active = true;
    handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
    );
    assert_eq!(
        app.drafts.get(&priv_key).map(String::as_str),
        Some("DRAFT_TOKEN"),
        "quarantined draft must not be mutated by Backspace"
    );
    app.compose_active = false;
    let retry_cmds = handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
    );
    assert!(
        !retry_cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::SendChat { .. })),
        "retry must be blocked while quarantined"
    );

    // Open BotView and NodePanel hide quarantined data.
    assert!(app.ps.open_bot_entry().is_none());
    app.cols = 120;
    app.rows = 36;
    app.main_view = MainView::NodePanel;
    app.ps.open_node_panel_host = Some(peer);
    let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();
    term.draw(|f| render(f, &mut app, Theme::no_color_ascii()))
        .unwrap();
    let full: String = (0..36)
        .map(|y| {
            (0..120)
                .map(|x| term.backend().buffer()[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !full.contains("dr-eggbot"),
        "quarantined Node Panel leaked peer:\n{full}"
    );

    // Confirmed denial clears draft, delivery, session, and active_thread_id.
    let fence_epoch = app.ps.fence.client_fence_epoch;
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::ThreadRevalidated {
            fence_epoch,
            thread_id: priv_thread,
            authorized: Some(false),
        },
    );
    assert!(!app.drafts.contains_key(&priv_key));
    assert!(!app.deliveries.contains_key(&priv_key));
    assert_eq!(app.active_thread_id, None);
    assert!(!app.sessions.iter().any(|s| s.thread_id == priv_thread));

    // Finding 9: Live CatalogEntryRemoved syncs sidebar_cursor to restored sibling kit.
    let (mut app2, local2, ..) = make_fixture();
    app2.focus = FocusPane::Sidebar;
    let rows = app2.ps.build_sidebar_rows("oos");
    let vex_idx = rows
        .iter()
        .position(|r| matches!(r, SidebarRow::Bot { entry, .. } if entry.bot_id == vex))
        .unwrap();
    app2.sidebar_cursor = vex_idx;
    app2.ps.focused_row_id = Some(rows[vex_idx].id());
    let _ = apply_backend_msg(
        &mut app2,
        BackendMsg::Event {
            sequence: Sequence(2100),
            event: SomadEvent::CatalogEntryRemoved {
                host_id: local2,
                policy_generation: 13,
                bot_id: Some(vex),
                squad_id: None,
                vault_id: None,
            },
        },
    );
    let new_rows = app2.ps.build_sidebar_rows("oos");
    assert_eq!(
        new_rows[app2.sidebar_cursor].id(),
        SidebarRowId::Bot {
            host_id: local2,
            bot_id: kit,
        },
        "sidebar_cursor must match restored sibling kit"
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn vex_fourth_review_findings_fixed() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use soma_tui::apply_backend_msg;
    use soma_tui::client::{BackendCmd, BackendMsg};
    use soma_tui::input::handle_key;
    use soma_tui::state::{DraftKey, MainView};
    use synapse::ids::{ProjectId, Sequence, SessionId};
    use synapse::replay::ResyncReason;
    use synapse::somad::{ProjectChatBinding, SessionKind, SessionRecord, TurnRecord};
    use synapse::visibility::Origin;

    let (mut app, local, _peer, work, personal, _acme, clara, _kit, _vex, _egg, _squad) =
        make_fixture();
    let proj_id = ProjectId::from_uuid(uuid_n(0xc001));
    let proj_session = SessionId::from_uuid(uuid_n(0x8880));
    let proj_thread = ThreadId::from_uuid(uuid_n(0x8881));
    app.active_project_id = Some(proj_id);
    app.main_view = MainView::ProjectChat;
    let ws_id = WorkspaceId::from_uuid(uuid_n(0xb001));
    app.upsert_project_chat(
        ProjectChatBinding {
            project_id: proj_id,
            workspace_id: ws_id,
            session_id: proj_session,
            thread_id: proj_thread,
            lead_bot_id: clara,
            lead_bot_slug: synapse::ids::AgentSlug::parse("clara").unwrap(),
            lead_display_name: "clara".to_string(),
            peer_tainted: false,
            policy_generation: 12,
        },
        SessionRecord {
            session_id: proj_session,
            thread_id: proj_thread,
            kind: SessionKind::ProjectChat {
                workspace_id: ws_id,
                project_id: proj_id,
                lead_bot_id: clara,
            },
            title: "Project".to_string(),
            peer_tainted: false,
            latest_sequence: Sequence(1),
        },
    );
    app.turns_by_thread.insert(
        proj_thread,
        vec![TurnRecord {
            turn_id: synapse::ids::TurnId::from_uuid(uuid_n(0x5551)),
            thread_id: proj_thread,
            item_id: ItemId::from_uuid(uuid_n(0x5552)),
            origin: Origin {
                author: "owen".to_string(),
                principal: synapse::visibility::Principal {
                    subject: synapse::visibility::PrincipalSubject::Person {
                        id: synapse::ids::PersonId::from_uuid(uuid_n(0x0001)),
                    },
                    display_name: None,
                },
                via: DaemonName::parse("soma-local").unwrap(),
                on_behalf_of: Vec::new(),
            },
            text: "SECRET_TURN_TEXT".to_string(),
            sequence: Sequence(1),
            created_at: ts(),
            roster_revision: None,
            conf_audience: std::collections::BTreeSet::new(),
            mentions: Vec::new(),
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: None,
            sender_device_id: None,
        }],
    );
    app.drafts.insert(
        DraftKey {
            account_id: "owen".into(),
            profile_id: Some(work),
            host_id: local,
            workspace_id: WorkspaceId::from_uuid(uuid_n(0xb001)),
            session_id: proj_session,
            thread_id: proj_thread,
        },
        "proj-draft".into(),
    );

    // Finding 2: Quarantine hides transcript text as well as draft.
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::Resync {
            reason: ResyncReason::VisibilityRevoked,
            high_water: Some(Sequence(2200)),
        },
    );
    app.cols = 120;
    app.rows = 36;
    let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();
    term.draw(|f| render(f, &mut app, Theme::no_color_ascii()))
        .unwrap();
    let full: String = (0..36)
        .map(|y| {
            (0..120)
                .map(|x| term.backend().buffer()[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !full.contains("SECRET_TURN_TEXT"),
        "quarantined transcript must be hidden:\n{full}"
    );

    // Finding 1: Confirmed denial clears project_chats & project_threads so Ctrl-G sends nothing.
    let fence_epoch = app.ps.fence.client_fence_epoch;
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::ThreadRevalidated {
            fence_epoch,
            thread_id: proj_thread,
            authorized: Some(false),
        },
    );
    assert!(!app.project_chats.contains_key(&proj_id));
    assert!(!app.project_threads.contains_key(&proj_id));
    app.focus = FocusPane::Main;
    handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
    );
    let send_cmds = handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('g'), KeyModifiers::CONTROL),
    );
    assert!(
        !send_cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::SendChat { .. })),
        "denied project chat must not accept sends"
    );

    // Finding 4 & 5: Enter on Kit emits OpenBotView; Enter on NodeHeader emits LoadNodePanel;
    // Enter on SpaceHeading switches Profile and emits ResubscribeCatalog.
    let (mut nav, local2, _peer2, _w, _p, _a, _c, kit2, _v, _e, _s) = make_fixture();
    nav.focus = FocusPane::Sidebar;
    let rows = nav.ps.build_sidebar_rows("oos");
    nav.sidebar_cursor = rows
        .iter()
        .position(|r| matches!(r, SidebarRow::Bot { entry, .. } if entry.bot_id == kit2))
        .unwrap();
    let bot_cmds = handle_key(&mut nav, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        bot_cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::OpenBotView { bot_id, .. } if *bot_id == kit2)),
        "expected OpenBotView on Enter"
    );

    nav.focus = FocusPane::Sidebar;
    nav.sidebar_cursor = rows
        .iter()
        .position(|r| matches!(r, SidebarRow::NodeHeader { host, .. } if host.host_id == local2))
        .unwrap();
    let node_cmds = handle_key(&mut nav, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        node_cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::LoadNodePanel { host_id, .. } if *host_id == local2)),
        "expected LoadNodePanel on Enter"
    );

    nav.focus = FocusPane::Sidebar;
    nav.sidebar_cursor = 0; // SpaceHeading
    let switch_cmds = handle_key(&mut nav, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(nav.ps.active_profile_id, Some(personal));
    assert!(
        switch_cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::ResubscribeCatalog { profile_id, .. } if *profile_id == Some(personal))),
        "expected ResubscribeCatalog on cross-Profile switch"
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn vex_fifth_review_findings_fixed() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use soma_tui::apply_backend_msg;
    use soma_tui::client::{BackendCmd, BackendMsg};
    use soma_tui::input::handle_key;
    use soma_tui::state::MainView;
    use synapse::ids::{Sequence, SessionId};
    use synapse::replay::ResyncReason;
    use synapse::somad::{MainThreadBinding, SessionKind, SessionRecord, TurnRecord};
    use synapse::visibility::Origin;

    // Finding 1: Private thread with NO draft MUST still be quarantined and revalidated.
    let (mut app, local, _peer, work, personal, _acme, _clara, kit, vex, _egg, _squad) =
        make_fixture();
    let priv_session = SessionId::from_uuid(uuid_n(0x6660));
    let priv_thread = ThreadId::from_uuid(uuid_n(0x6661));
    app.sessions.push(SessionRecord {
        session_id: priv_session,
        thread_id: priv_thread,
        kind: SessionKind::Standing { bot_id: Some(kit) },
        title: "NoDraft".to_string(),
        peer_tainted: false,
        latest_sequence: Sequence(1),
    });
    app.active_thread_id = Some(priv_thread);
    app.turns_by_thread.insert(
        priv_thread,
        vec![TurnRecord {
            turn_id: synapse::ids::TurnId::from_uuid(uuid_n(0x6662)),
            thread_id: priv_thread,
            item_id: ItemId::from_uuid(uuid_n(0x6663)),
            origin: Origin {
                author: "owen".to_string(),
                principal: synapse::visibility::Principal {
                    subject: synapse::visibility::PrincipalSubject::Person {
                        id: synapse::ids::PersonId::from_uuid(uuid_n(0x0001)),
                    },
                    display_name: None,
                },
                via: DaemonName::parse("soma-local").unwrap(),
                on_behalf_of: Vec::new(),
            },
            text: "NODRAFT_SECRET".to_string(),
            sequence: Sequence(1),
            created_at: ts(),
            roster_revision: None,
            conf_audience: std::collections::BTreeSet::new(),
            mentions: Vec::new(),
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: None,
            sender_device_id: None,
        }],
    );
    app.main_view = MainView::Chat;
    let reval_cmds = apply_backend_msg(
        &mut app,
        BackendMsg::Resync {
            reason: ResyncReason::VisibilityRevoked,
            high_water: Some(Sequence(3000)),
        },
    );
    assert!(
        reval_cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::RevalidateThread { thread_id, .. } if *thread_id == priv_thread)),
        "no-draft open thread must be revalidated"
    );
    assert!(app.ps.fence.is_thread_quarantined(priv_thread));

    // Finding 3: Delayed pre-revocation BotViewLoaded reply MUST be dropped.
    let old_epoch = app.ps.fence.client_fence_epoch - 1;
    let stale_snap = BotInspectorSnapshotData {
        profile_id: work,
        target_host_id: local,
        bot_id: kit,
        bot_role: BotRoleWire::Worker,
        direct_chat_allowed: true,
        selection_generation: 1,
        selection: InspectorSelection::MainThread {
            thread_id: Some(priv_thread),
        },
        main_thread_binding: Some(MainThreadBinding {
            session_id: priv_session,
            thread_id: priv_thread,
            label: "Main chat".to_string(),
        }),
        active_run_id: None,
        cost_usage: InspectorCostUsage {
            cost_status: CostStatusWire::Reported,
            amount_micros: Some(140_000),
            input_tokens: 30,
            output_tokens: 15,
        },
        activity: Vec::new(),
        up_next: Vec::new(),
        active_schedules: Vec::new(),
        delegation_graph: DelegationGraph::default(),
        evaluated_epochs: std::collections::BTreeMap::default(),
    };
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::BotViewLoaded {
            fence_epoch: old_epoch,
            inspector: Some(stale_snap.clone()),
            assigned_tasks: None,
            config: None,
        },
    );
    assert!(app.ps.bot_inspector.snapshot.is_none());

    // Finding 4: Bot View renders typed composer draft visibly (`HELLO_KIT`).
    let (mut bapp, local2, _p2, _w2, _pr2, _a2, _c2, kit2, _v2, _e2, _s2) = make_fixture();
    bapp.cols = 120;
    bapp.rows = 36;
    let ws_oos = WorkspaceId::from_uuid(uuid_n(0xb001));
    bapp.workspaces.push(synapse::somad::WorkspaceRecord {
        workspace_id: ws_oos,
        slug: "oos".to_string(),
        display_name: "OOS".to_string(),
        revision: 1,
    });
    bapp.active_workspace_id = Some(ws_oos);
    bapp.ps.open_bot_fresh(local2, kit2);
    bapp.main_view = MainView::BotView;
    bapp.focus = FocusPane::Main;
    bapp.ps
        .bot_inspector
        .apply_snapshot(BotInspectorSnapshotData {
            bot_id: kit2,
            target_host_id: local2,
            selection_generation: bapp.ps.bot_inspector.active_selection_generation,
            ..stale_snap
        });
    handle_key(
        &mut bapp,
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
    );
    for ch in "HELLO_KIT".chars() {
        handle_key(
            &mut bapp,
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
        );
    }
    let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();
    term.draw(|f| render(f, &mut bapp, Theme::no_color_ascii()))
        .unwrap();
    let frame: String = (0..36)
        .map(|y| {
            (0..120)
                .map(|x| term.backend().buffer()[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        frame.contains("HELLO_KIT"),
        "Bot View must render typed draft:\n{frame}"
    );

    // Finding 7: Opening chat-disabled vex clears kit's cost and sets direct_chat_allowed=false.
    handle_key(&mut bapp, KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    bapp.focus = FocusPane::Sidebar;
    let rows = bapp.ps.build_sidebar_rows("oos");
    bapp.sidebar_cursor = rows
        .iter()
        .position(|r| matches!(r, SidebarRow::Bot { entry, .. } if entry.bot_id == vex))
        .unwrap();
    let vex_cmds = handle_key(&mut bapp, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(bapp.ps.bot_inspector.snapshot.is_none());
    assert!(vex_cmds.iter().any(|c| matches!(
        c,
        BackendCmd::OpenBotView {
            bot_id,
            direct_chat_allowed: false,
            ..
        } if *bot_id == vex
    )));

    // Finding 5: Switching from Work to Personal immediately clears old Work rows.
    bapp.ps.switch_profile(personal);
    assert!(bapp.ps.catalog.bots.is_empty());
    assert!(bapp.ps.catalog.hosts.is_empty());
    assert_eq!(bapp.ps.active_favorites(), Vec::<&FavoriteBotEntry>::new());
}

#[allow(clippy::too_many_lines)]
#[test]
fn vex_sixth_review_findings_fixed() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use soma_tui::apply_backend_msg;
    use soma_tui::client::{BackendCmd, BackendMsg};
    use soma_tui::input::handle_key;
    use soma_tui::state::MainView;
    use synapse::ids::{Sequence, SessionId};
    use synapse::somad::{MainThreadBinding, SessionKind, SessionRecord, TurnRecord};
    use synapse::visibility::Origin;

    // Finding 2: Mismatched-Profile Catalog snapshot is discarded when Personal is active.
    let (mut app, _local, _peer, work, personal, _acme, _clara, _kit, _vex, _egg, _squad) =
        make_fixture();
    let work_hosts: Vec<_> = app.ps.catalog.hosts.values().cloned().collect();
    let work_bots: Vec<_> = app.ps.catalog.bots.values().cloned().collect();
    app.ps.switch_profile(personal);
    let epoch = app.ps.fence.client_fence_epoch;
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::CatalogResnapshot {
            fence_epoch: epoch,
            snapshot: SomadSnapshot::Catalog {
                catalog_revision: 9999,
                profile_id: Some(work),
                layout_revision: 12,
                hosts: work_hosts,
                workspaces: Vec::new(),
                favorites: Vec::new(),
                spaces: Vec::new(),
                squads: Vec::new(),
                bots: work_bots,
                vaults: Vec::new(),
            },
        },
    );
    assert_eq!(app.ps.active_profile_id, Some(personal));
    assert!(app.ps.catalog.bots.is_empty());

    // Finding 4: Bot View keeps tail of long transcript AND END_MARKER of draft visible.
    let (mut bapp, local2, _p2, work2, _pr2, _a2, _c2, kit2, _v2, _e2, _s2) = make_fixture();
    let ws_oos = WorkspaceId::from_uuid(uuid_n(0xb001));
    bapp.workspaces.push(synapse::somad::WorkspaceRecord {
        workspace_id: ws_oos,
        slug: "oos".to_string(),
        display_name: "OOS".to_string(),
        revision: 1,
    });
    bapp.active_workspace_id = Some(ws_oos);
    bapp.cols = 120;
    bapp.rows = 36;
    let sid = SessionId::from_uuid(uuid_n(0x4440));
    let tid = ThreadId::from_uuid(uuid_n(0x4441));
    bapp.sessions.push(SessionRecord {
        session_id: sid,
        thread_id: tid,
        kind: SessionKind::Standing { bot_id: Some(kit2) },
        title: "Kit".to_string(),
        peer_tainted: false,
        latest_sequence: Sequence(40),
    });
    let mut turns = Vec::new();
    for i in 1..=40u64 {
        turns.push(TurnRecord {
            turn_id: synapse::ids::TurnId::from_uuid(uuid_n(0x3000 + u128::from(i))),
            thread_id: tid,
            item_id: ItemId::from_uuid(uuid_n(0x4000 + u128::from(i))),
            origin: Origin {
                author: "owen".to_string(),
                principal: synapse::visibility::Principal {
                    subject: synapse::visibility::PrincipalSubject::Person {
                        id: synapse::ids::PersonId::from_uuid(uuid_n(0x0001)),
                    },
                    display_name: None,
                },
                via: DaemonName::parse("soma-local").unwrap(),
                on_behalf_of: Vec::new(),
            },
            text: format!("turn-{i}"),
            sequence: Sequence(i),
            created_at: ts(),
            roster_revision: None,
            conf_audience: std::collections::BTreeSet::new(),
            mentions: Vec::new(),
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: None,
            sender_device_id: None,
        });
    }
    bapp.turns_by_thread.insert(tid, turns);
    bapp.ps.open_bot_fresh(local2, kit2);
    bapp.main_view = MainView::BotView;
    bapp.focus = FocusPane::Main;

    // Finding 5: BotViewLoaded with verified main_thread_binding emits SelectThread.
    let sel_gen = bapp.ps.bot_inspector.active_selection_generation;
    let b_epoch = bapp.ps.fence.client_fence_epoch;
    let load_cmds = apply_backend_msg(
        &mut bapp,
        BackendMsg::BotViewLoaded {
            fence_epoch: b_epoch,
            inspector: Some(BotInspectorSnapshotData {
                profile_id: work2,
                target_host_id: local2,
                bot_id: kit2,
                bot_role: BotRoleWire::Worker,
                direct_chat_allowed: true,
                selection_generation: sel_gen,
                selection: InspectorSelection::MainThread {
                    thread_id: Some(tid),
                },
                main_thread_binding: Some(MainThreadBinding {
                    session_id: sid,
                    thread_id: tid,
                    label: "Main chat".to_string(),
                }),
                active_run_id: None,
                cost_usage: InspectorCostUsage {
                    cost_status: CostStatusWire::Unreported,
                    amount_micros: None,
                    input_tokens: 0,
                    output_tokens: 0,
                },
                activity: Vec::new(),
                up_next: Vec::new(),
                active_schedules: Vec::new(),
                delegation_graph: DelegationGraph::default(),
                evaluated_epochs: std::collections::BTreeMap::default(),
            }),
            assigned_tasks: None,
            config: None,
        },
    );
    assert!(
        load_cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::SelectThread { thread_id } if *thread_id == tid)),
        "expected SelectThread for verified main_thread_binding"
    );
    assert_eq!(bapp.active_thread_id, Some(tid));

    handle_key(
        &mut bapp,
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
    );
    let long_draft = format!("{}END_MARKER", "a".repeat(80));
    for ch in long_draft.chars() {
        handle_key(
            &mut bapp,
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
        );
    }
    let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();
    term.draw(|f| render(f, &mut bapp, Theme::no_color_ascii()))
        .unwrap();
    let frame: String = (0..36)
        .map(|y| {
            (0..120)
                .map(|x| term.backend().buffer()[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(frame.contains("turn-40"), "latest turn missing:\n{frame}");
    assert!(
        frame.contains("END_MARKER"),
        "draft tail END_MARKER must remain visible:\n{frame}"
    );
}

#[test]
#[allow(clippy::too_many_lines, clippy::similar_names)]
fn vex_seventh_review_findings_fixed() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use soma_tui::apply_backend_msg;
    use soma_tui::client::{BackendCmd, BackendMsg};
    use soma_tui::input::handle_key;
    use soma_tui::render::render;
    use soma_tui::state::{App, MainView};
    use soma_tui::theme::Theme;
    use synapse::ids::{CommandId, ItemId, Sequence, SessionId, ThreadId};
    use synapse::somad::{
        BotInspectorSnapshotData, BotRoleWire, CatalogAvailability, CostStatusWire,
        DelegationGraph, InspectorCostUsage, InspectorSelection, IntakePolicyWire,
        MainThreadBinding, RoutingReceipt, RoutingReceiptStatus, SessionKind, SessionRecord,
    };

    let mut app = App::new("acct", "ws://local", "local", 100);
    let local = HostId::from_uuid(uuid_n(0x0001));
    app.conn = soma_tui::state::ConnBadge::Connected {
        host_name: "local".to_string(),
        host_id: local,
        principal: "owen".to_string(),
        role: "owner".to_string(),
    };
    let work = uuid_n(0x1001);
    let kit = BotId::from_uuid(uuid_n(0x0101));
    let clara = BotId::from_uuid(uuid_n(0x0102));
    let ops = BotId::from_uuid(uuid_n(0x0103));
    let other_tid = ThreadId::from_uuid(uuid_n(0x2001));
    let kit_tid = ThreadId::from_uuid(uuid_n(0x2002));
    let clara_tid = ThreadId::from_uuid(uuid_n(0x2003));
    let ws_oos = WorkspaceId::from_uuid(uuid_n(0xb007));
    app.workspaces.push(synapse::somad::WorkspaceRecord {
        workspace_id: ws_oos,
        slug: "oos".to_string(),
        display_name: "OOS".to_string(),
        revision: 1,
    });
    app.active_workspace_id = Some(ws_oos);
    let other_sid = SessionId::from_uuid(uuid_n(0x2101));
    let kit_sid = SessionId::from_uuid(uuid_n(0x2102));
    let clara_sid = SessionId::from_uuid(uuid_n(0x2103));
    app.ps.active_profile_id = Some(work);
    app.ps.catalog.bots.insert(
        (local, kit),
        make_bot(
            local,
            kit,
            "kit",
            "local",
            BotRoleWire::Worker,
            true,
            CatalogAvailability::Online,
            0,
            0,
            vec![],
        ),
    );
    app.ps.catalog.bots.insert(
        (local, clara),
        make_bot(
            local,
            clara,
            "clara",
            "local",
            BotRoleWire::Lead,
            true,
            CatalogAvailability::Online,
            0,
            0,
            vec![],
        ),
    );
    app.ps.catalog.bots.insert(
        (local, ops),
        make_bot(
            local,
            ops,
            "ops",
            "local",
            BotRoleWire::Lead,
            true,
            CatalogAvailability::Online,
            0,
            0,
            vec![],
        ),
    );
    for (sid, tid, title, kind) in [
        (
            other_sid,
            other_tid,
            "Other",
            SessionKind::Standing { bot_id: None },
        ),
        (
            kit_sid,
            kit_tid,
            "Kit",
            SessionKind::Standing { bot_id: Some(kit) },
        ),
        (
            clara_sid,
            clara_tid,
            "Clara",
            SessionKind::Standing {
                bot_id: Some(clara),
            },
        ),
    ] {
        app.sessions.push(SessionRecord {
            session_id: sid,
            thread_id: tid,
            kind,
            title: title.to_string(),
            peer_tainted: false,
            latest_sequence: Sequence(0),
        });
    }

    // Finding 1: delayed BotViewLoaded after leaving BotView via `g c` must not hijack active_thread_id.
    app.active_thread_id = Some(other_tid);
    app.ps.open_bot_fresh(local, kit);
    app.main_view = MainView::BotView;
    let stale_sel_gen = app.ps.bot_inspector.active_selection_generation;
    let epoch = app.ps.fence.client_fence_epoch;
    handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE),
    );
    handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE),
    );
    assert_eq!(app.main_view, MainView::Chat);
    assert!(app.ps.open_bot.is_none());
    handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
    );
    for ch in "FIRST".chars() {
        handle_key(
            &mut app,
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
        );
    }
    let cmds = apply_backend_msg(
        &mut app,
        BackendMsg::BotViewLoaded {
            fence_epoch: epoch,
            inspector: Some(BotInspectorSnapshotData {
                profile_id: work,
                target_host_id: local,
                bot_id: kit,
                bot_role: BotRoleWire::Worker,
                direct_chat_allowed: true,
                selection_generation: stale_sel_gen,
                selection: InspectorSelection::MainThread {
                    thread_id: Some(kit_tid),
                },
                main_thread_binding: Some(MainThreadBinding {
                    session_id: kit_sid,
                    thread_id: kit_tid,
                    label: "Main chat".to_string(),
                }),
                active_run_id: None,
                cost_usage: InspectorCostUsage {
                    cost_status: CostStatusWire::Unreported,
                    amount_micros: None,
                    input_tokens: 0,
                    output_tokens: 0,
                },
                activity: Vec::new(),
                up_next: Vec::new(),
                active_schedules: Vec::new(),
                delegation_graph: DelegationGraph::default(),
                evaluated_epochs: std::collections::BTreeMap::default(),
            }),
            assigned_tasks: None,
            config: None,
        },
    );
    assert!(
        !cmds
            .iter()
            .any(|c| matches!(c, BackendCmd::SelectThread { thread_id } if *thread_id == kit_tid)),
        "late BotViewLoaded must not subscribe Kit thread after leaving BotView"
    );
    assert_eq!(app.active_thread_id, Some(other_tid));
    for ch in "SECOND".chars() {
        handle_key(
            &mut app,
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
        );
    }
    let send_cmds = handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('g'), KeyModifiers::CONTROL),
    );
    assert!(send_cmds.iter().any(|c| matches!(
        c,
        BackendCmd::SendChat { thread_id, text, .. } if *thread_id == other_tid && text == "FIRSTSECOND"
    )));

    // Finding 2: 40 Clara receipts keep LEAD_DRAFT visible, and switching to Ops hides Clara receipts.
    app.ps.open_bot_fresh(local, clara);
    app.main_view = MainView::BotView;
    let clara_sel_gen = app.ps.bot_inspector.active_selection_generation;
    let _ = apply_backend_msg(
        &mut app,
        BackendMsg::BotViewLoaded {
            fence_epoch: epoch,
            inspector: Some(BotInspectorSnapshotData {
                profile_id: work,
                target_host_id: local,
                bot_id: clara,
                bot_role: BotRoleWire::Lead,
                direct_chat_allowed: true,
                selection_generation: clara_sel_gen,
                selection: InspectorSelection::MainThread {
                    thread_id: Some(clara_tid),
                },
                main_thread_binding: Some(MainThreadBinding {
                    session_id: clara_sid,
                    thread_id: clara_tid,
                    label: "Main chat".to_string(),
                }),
                active_run_id: None,
                cost_usage: InspectorCostUsage {
                    cost_status: CostStatusWire::Unreported,
                    amount_micros: None,
                    input_tokens: 0,
                    output_tokens: 0,
                },
                activity: Vec::new(),
                up_next: Vec::new(),
                active_schedules: Vec::new(),
                delegation_graph: DelegationGraph::default(),
                evaluated_epochs: std::collections::BTreeMap::default(),
            }),
            assigned_tasks: None,
            config: None,
        },
    );
    for i in 1..=40u64 {
        app.ps.routing_receipts.push(RoutingReceipt {
            receipt_id: uuid_n(0x5000 + u128::from(i)),
            command_id: CommandId::from_client(uuid_n(0x7000 + u128::from(i))).expect("cmd"),
            profile_id: work,
            lead_bot_id: clara,
            message_id: ItemId::from_uuid(uuid_n(0x6000 + u128::from(i))),
            routing_revision: 1,
            session_kind: "internal_routing_thread".to_string(),
            internal_thread_id: Some(clara_tid),
            intake_policy_applied: IntakePolicyWire::TriageOnly,
            project_id: None,
            project_label: Some(format!("ClaraProj-{i}")),
            task_id: None,
            target_bot_id: None,
            status: RoutingReceiptStatus::PendingProject,
            created_at: ts(),
            updated_at: ts(),
        });
    }
    handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
    );
    for ch in "LEAD_DRAFT".chars() {
        handle_key(
            &mut app,
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
        );
    }
    let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();
    term.draw(|f| render(f, &mut app, Theme::no_color_ascii()))
        .unwrap();
    let clara_frame: String = (0..36)
        .map(|y| {
            (0..120)
                .map(|x| term.backend().buffer()[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        clara_frame.contains("LEAD_DRAFT"),
        "composer draft must remain visible despite 40 receipts:\n{clara_frame}"
    );

    app.ps.open_bot_fresh(local, ops);
    term.draw(|f| render(f, &mut app, Theme::no_color_ascii()))
        .unwrap();
    let ops_frame: String = (0..36)
        .map(|y| {
            (0..120)
                .map(|x| term.backend().buffer()[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !ops_frame.contains("ClaraProj-"),
        "Clara receipts must not leak into Ops BotView:\n{ops_frame}"
    );
}
