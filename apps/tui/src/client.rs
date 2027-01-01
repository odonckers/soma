//! Async `soma-client` bridge feeding live Synapse events and RPC results into `App`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use soma_client::{
    ClientError, ConnectionEvent, HostConnection, HostEndpoint, SubscriptionHandle, new_command_id,
};
use synapse::error::ErrorCode;
use synapse::handshake::Capability;
use synapse::ids::{
    ApprovalId, CommandId, HostId, IssueId, ItemId, ProjectId, QualifiedAddress, RunId, Sequence,
    ThreadId, TurnId, WorkspaceId,
};
use synapse::replay::ResyncReason;
use synapse::somad::{
    ApprovalDecision, ApprovalRecord, GatewayDocSummary, HandoffDirection, InboxItem,
    InboxMutation, IssueComment, IssuePriority, IssueRecord, PeerHandoffRecord, ProjectRecord,
    SomadEvent, SomadSnapshot, SomadSubscriptionTarget, TransitionPreview, TurnDeltaFrame,
    WorkspaceRecord,
};
use tokio::sync::mpsc;

use crate::state::DraftKey;

/// Commands sent from the UI loop to the background `soma-client` worker.
#[derive(Debug, Clone)]
pub enum BackendCmd {
    RefreshAll {
        epoch: u64,
    },
    SelectWorkspace {
        workspace_id: WorkspaceId,
    },
    SelectProject {
        project_id: ProjectId,
    },
    SelectIssue {
        issue_id: IssueId,
    },
    SelectRunLog {
        run_id: RunId,
    },
    SelectThread {
        thread_id: ThreadId,
    },
    PreviewTransition {
        issue_id: IssueId,
        to_status: String,
    },
    TransitionIssue {
        command_id: CommandId,
        issue_id: IssueId,
        base_revision: u64,
        to_status: String,
    },
    CreateIssue {
        command_id: CommandId,
        project_id: ProjectId,
        title: String,
        description: String,
        priority: IssuePriority,
        parent_id: Option<IssueId>,
        stage: Option<u32>,
    },
    AddComment {
        command_id: CommandId,
        issue_id: IssueId,
        parent_comment_id: Option<ItemId>,
        body: String,
    },
    CreatePeerHandoff {
        command_id: CommandId,
        direction: HandoffDirection,
        to: QualifiedAddress,
        issue_id: IssueId,
    },
    ReviewPeerHandoff {
        command_id: CommandId,
        handoff_id: ItemId,
        challenge_id: String,
        accept: bool,
    },
    ApplyInboxMutation {
        command_id: CommandId,
        mutation: InboxMutation,
    },
    SendChat {
        key: DraftKey,
        command_id: CommandId,
        thread_id: ThreadId,
        text: String,
    },
    DecideApproval {
        command_id: CommandId,
        approval_id: ApprovalId,
        base_revision: u64,
        decision: ApprovalDecision,
    },
    RefreshApproval {
        approval_id: ApprovalId,
    },
    LoadDocs {
        epoch: u64,
        workspace_id: Option<WorkspaceId>,
    },
    LoadProfilesSpaces,
    ResubscribeCatalog {
        profile_id: Option<uuid::Uuid>,
        space_id: Option<uuid::Uuid>,
        fence_epoch: u64,
    },
    RevalidateThread {
        thread_id: ThreadId,
        fence_epoch: u64,
    },
    RevalidateBot {
        profile_id: Option<uuid::Uuid>,
        host_id: HostId,
        bot_id: synapse::ids::BotId,
        fence_epoch: u64,
    },
    OpenBotView {
        profile_id: uuid::Uuid,
        host_id: HostId,
        bot_id: synapse::ids::BotId,
        selection_generation: u64,
        direct_chat_allowed: bool,
        fence_epoch: u64,
    },
    LoadNodePanel {
        profile_id: uuid::Uuid,
        host_id: HostId,
        fence_epoch: u64,
    },
    Reconnect,
}

/// Messages delivered from the background `soma-client` worker to the UI loop.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum BackendMsg {
    Connected {
        host_name: String,
        host_id: HostId,
        principal: String,
        role: String,
        capabilities: BTreeSet<Capability>,
    },
    Reconnecting {
        attempt: usize,
        last_error: String,
    },
    Denied {
        reason: String,
    },
    Offline {
        reason: String,
    },
    StateReset {
        reason: String,
    },
    Snapshot(SomadSnapshot),
    /// Workspace/project list result tagged with request epoch so stale refreshes
    /// cannot repopulate revoked workspace data.
    WorkspaceListed {
        epoch: u64,
        workspace: WorkspaceRecord,
        projects: Vec<ProjectRecord>,
    },
    /// Session list metadata update (does NOT wipe cached thread history, #5).
    SessionsListed {
        epoch: u64,
        sessions: Vec<synapse::somad::SessionRecord>,
    },
    /// Node-verified private project chat bindings resolved separately from standing sessions.
    ProjectChatsResolved {
        epoch: u64,
        chats: std::collections::BTreeMap<
            ProjectId,
            (
                synapse::somad::ProjectChatBinding,
                synapse::somad::SessionRecord,
            ),
        >,
    },
    Event {
        sequence: Sequence,
        event: SomadEvent,
    },
    TurnDelta(TurnDeltaFrame),
    Resync {
        reason: ResyncReason,
        high_water: Option<Sequence>,
    },
    TransitionPreview(TransitionPreview),
    TransitionDone {
        command_id: CommandId,
        result: Result<IssueRecord, String>,
    },
    CreateIssueDone {
        command_id: CommandId,
        result: Result<IssueRecord, String>,
    },
    CommentDone {
        command_id: CommandId,
        result: Result<IssueComment, String>,
    },
    HandoffDone {
        command_id: CommandId,
        result: Result<PeerHandoffRecord, String>,
    },
    InboxMutationDone {
        command_id: CommandId,
        result: Result<InboxItem, String>,
    },
    ChatResult {
        key: DraftKey,
        command_id: CommandId,
        text: String,
        result: ChatSendOutcome,
    },
    ApprovalResult {
        approval_id: ApprovalId,
        outcome: ApprovalSendOutcome,
    },
    ApprovalRefreshed {
        approval_id: ApprovalId,
        result: Result<ApprovalRecord, String>,
    },
    DocsLoaded {
        epoch: u64,
        workspace_id: Option<WorkspaceId>,
        mounts: Vec<String>,
        docs: Vec<GatewayDocSummary>,
        unavailable: Option<String>,
    },
    ProfilesLoaded {
        profiles: Vec<synapse::somad::ProfileSummary>,
        all_spaces: Vec<synapse::somad::CatalogSpaceEntry>,
    },
    BotViewLoaded {
        fence_epoch: u64,
        inspector: Option<synapse::somad::BotInspectorSnapshotData>,
        assigned_tasks: Option<synapse::somad::BotAssignedTasksView>,
        config: Option<synapse::somad::BotConfigView>,
    },
    NodePanelLoaded {
        fence_epoch: u64,
        panel: synapse::somad::NodePanelView,
    },
    CatalogResnapshot {
        fence_epoch: u64,
        snapshot: SomadSnapshot,
    },
    ThreadRevalidated {
        fence_epoch: u64,
        thread_id: ThreadId,
        /// `Some(true)` = authorized, `Some(false)` = confirmed denied (`Forbidden`/`NotFound`),
        /// `None` = unresolved (timeout/disconnect; keep hidden and suspended).
        authorized: Option<bool>,
    },
    BotRevalidated {
        fence_epoch: u64,
        host_id: HostId,
        bot_id: synapse::ids::BotId,
        authorized: Option<bool>,
    },
    Error(String),
}

#[derive(Debug, Clone)]
pub enum ChatSendOutcome {
    Accepted { turn_id: TurnId, sequence: Sequence },
    Rejected(String),
    Unknown(String),
}

#[derive(Debug, Clone)]
pub enum ApprovalSendOutcome {
    Decided(ApprovalRecord),
    Rejected(String),
    Unknown(String),
}

/// Spawns the `soma-client` background worker task.
#[allow(clippy::too_many_lines)]
pub fn spawn_backend(
    endpoint: HostEndpoint,
    preferred_workspace: Option<String>,
    tx: mpsc::UnboundedSender<BackendMsg>,
) -> mpsc::UnboundedSender<BackendCmd> {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<BackendCmd>();

    tokio::spawn(async move {
        let conn = match HostConnection::connect(endpoint).await {
            Ok(c) => c,
            Err(err) => {
                send_connect_error(&tx, &err);
                // Keep channel alive so user can inspect the denied/offline screen and quit cleanly.
                while let Some(cmd) = cmd_rx.recv().await {
                    if matches!(cmd, BackendCmd::Reconnect) {
                        let _ = tx.send(BackendMsg::Offline {
                            reason: "restart soma-tui with a valid endpoint to reconnect"
                                .to_owned(),
                        });
                    }
                }
                return;
            }
        };

        if let Some(hello) = conn.server_hello() {
            let _ = tx.send(BackendMsg::Connected {
                host_name: hello.server.server_name.as_str().to_owned(),
                host_id: hello.server.host_id,
                principal: hello.visibility.principal_id.clone(),
                role: format!("{:?}", hello.role),
                capabilities: hello.capabilities.clone(),
            });
        }

        // Forward live connection events to the UI loop.
        let reset_epoch = Arc::new(AtomicU64::new(0));
        let mut events = conn.subscribe_events();
        let evt_tx = tx.clone();
        let conn_for_credits = conn.clone();
        let evt_epoch = Arc::clone(&reset_epoch);
        let forward_task = tokio::spawn(async move {
            loop {
                match events.recv().await {
                    Ok(ConnectionEvent::Connected(hello)) => {
                        let _ = evt_tx.send(BackendMsg::Connected {
                            host_name: hello.server.server_name.as_str().to_owned(),
                            host_id: hello.server.host_id,
                            principal: hello.visibility.principal_id.clone(),
                            role: format!("{:?}", hello.role),
                            capabilities: hello.capabilities.clone(),
                        });
                    }
                    Ok(ConnectionEvent::Reconnecting {
                        attempt,
                        last_error,
                    }) => {
                        let _ = evt_tx.send(BackendMsg::Reconnecting {
                            attempt,
                            last_error,
                        });
                    }
                    Ok(ConnectionEvent::Closed) => {
                        let _ = evt_tx.send(BackendMsg::Offline {
                            reason: "connection closed".to_owned(),
                        });
                        break;
                    }
                    Ok(ConnectionEvent::StateReset {
                        previous_host_id,
                        new_host_id,
                    }) => {
                        evt_epoch.fetch_add(1, Ordering::AcqRel);
                        let _ = evt_tx.send(BackendMsg::StateReset {
                            reason: format!(
                                "Server identity changed ({previous_host_id} -> {new_host_id}); cached state cleared"
                            ),
                        });
                    }
                    Ok(ConnectionEvent::Snapshot { snapshot, .. }) => {
                        let _ = evt_tx.send(BackendMsg::Snapshot(snapshot));
                    }
                    Ok(ConnectionEvent::Event {
                        sequence, event, ..
                    }) => {
                        let _ = evt_tx.send(BackendMsg::Event { sequence, event });
                    }
                    Ok(ConnectionEvent::TurnDelta(delta)) => {
                        // Replenish ephemeral TurnDelta credits continuously so streams
                        // never stop after the initial 64 chunks (#8).
                        let _ = conn_for_credits.grant_credits(delta.subscription_id, 1);
                        let _ = evt_tx.send(BackendMsg::TurnDelta(delta));
                    }
                    Ok(ConnectionEvent::Resync {
                        reason, high_water, ..
                    }) => {
                        if reason == ResyncReason::VisibilityRevoked {
                            evt_epoch.fetch_add(1, Ordering::AcqRel);
                        }
                        let _ = evt_tx.send(BackendMsg::Resync { reason, high_water });
                    }
                    Ok(ConnectionEvent::SubscriptionError { error, .. }) => {
                        let _ = evt_tx.send(BackendMsg::Error(format!(
                            "subscription error [{}]: {}",
                            error.code, error.message
                        )));
                    }
                    Ok(ConnectionEvent::Paired(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        let _ = evt_tx.send(BackendMsg::Resync {
                            reason: ResyncReason::Behind,
                            high_water: None,
                        });
                        let _ = evt_tx.send(BackendMsg::Error(format!(
                            "event buffer lagged by {n} frames; resyncing"
                        )));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        let mut active_subs = ActiveSubs {
            preferred_workspace,
            ..ActiveSubs::default()
        };
        bootstrap_initial(&conn, &tx, 0, &reset_epoch, &mut active_subs).await;

        while let Some(cmd) = cmd_rx.recv().await {
            handle_cmd(&conn, &tx, cmd, &reset_epoch, &mut active_subs).await;
        }

        forward_task.abort();
        conn.close();
    });

    cmd_tx
}

#[derive(Default)]
struct ActiveSubs {
    preferred_workspace: Option<String>,
    selected_profile_id: Option<uuid::Uuid>,
    selected_workspace_id: Option<WorkspaceId>,
    selected_project_id: Option<ProjectId>,
    catalog: Option<SubscriptionHandle>,
    bot_inspector: Option<SubscriptionHandle>,
    workspace: Option<SubscriptionHandle>,
    project: Option<SubscriptionHandle>,
    issue: Option<SubscriptionHandle>,
    run_log: Option<SubscriptionHandle>,
    thread: Option<SubscriptionHandle>,
}

async fn replace_sub(
    conn: &HostConnection,
    slot: &mut Option<SubscriptionHandle>,
    target: SomadSubscriptionTarget,
    initial_credits: u32,
) -> Result<(), ClientError> {
    if let Some(old) = slot.take() {
        let _ = old.unsubscribe().await;
    }
    let handle = conn.subscribe(target, None, initial_credits).await?;
    *slot = Some(handle);
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn bootstrap_initial(
    conn: &HostConnection,
    tx: &mpsc::UnboundedSender<BackendMsg>,
    epoch: u64,
    reset_epoch: &AtomicU64,
    subs: &mut ActiveSubs,
) {
    if reset_epoch.load(Ordering::Acquire) != epoch {
        return;
    }
    let _ = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 0)
        .await;
    let _ = conn
        .subscribe(SomadSubscriptionTarget::Inbox, None, 0)
        .await;
    let _ = conn
        .subscribe(SomadSubscriptionTarget::Approvals, None, 0)
        .await;
    let _ = conn
        .subscribe(SomadSubscriptionTarget::PeerHandoffs, None, 0)
        .await;

    // Load Profiles & subscribe to Catalog when `profiles_spaces` is active (ADR-0012).
    let mut active_profile_id: Option<uuid::Uuid> = None;
    if let Ok(synapse::somad::SomadResponse::Profiles { profiles, .. }) = conn.list_profiles().await
    {
        active_profile_id = subs
            .selected_profile_id
            .filter(|id| profiles.iter().any(|p| p.profile_id == *id))
            .or_else(|| profiles.first().map(|p| p.profile_id));
        subs.selected_profile_id = active_profile_id;
        let mut all_spaces = Vec::new();
        for p in &profiles {
            if let Ok(synapse::somad::SomadResponse::Spaces { spaces, .. }) =
                conn.list_spaces(p.profile_id).await
            {
                for s in spaces {
                    all_spaces.push(synapse::somad::CatalogSpaceEntry {
                        profile_id: s.profile_id,
                        space_id: s.space_id,
                        name: s.name,
                        cue: s.cue,
                        accent_token: s.accent_token,
                        sort_order: s.sort_order,
                        layout_revision: s.layout_revision,
                        source_host_ids: Vec::new(),
                        visible_counts: synapse::somad::CatalogCounts::default(),
                    });
                }
            }
        }
        let _ = tx.send(BackendMsg::ProfilesLoaded {
            profiles,
            all_spaces,
        });
    }
    if let Ok(synapse::somad::SomadResponse::Catalog {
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
        ..
    }) = conn
        .get_catalog(active_profile_id, std::collections::BTreeMap::new(), true)
        .await
    {
        let _ = tx.send(BackendMsg::Snapshot(SomadSnapshot::Catalog {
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
        }));
    }
    let _ = replace_sub(
        conn,
        &mut subs.catalog,
        SomadSubscriptionTarget::Catalog {
            profile_id: active_profile_id,
            workspaces_by_host: std::collections::BTreeMap::new(),
        },
        0,
    )
    .await;

    let workspaces = match conn.list_workspaces().await {
        Ok(ws) => ws,
        Err(err) => {
            let _ = tx.send(BackendMsg::Error(format!("list_workspaces: {err}")));
            return;
        }
    };
    if reset_epoch.load(Ordering::Acquire) != epoch {
        return;
    }

    let selected_ws = if let Some(target_id) = subs.selected_workspace_id {
        let Some(ws) = workspaces.iter().find(|w| w.workspace_id == target_id) else {
            let _ = tx.send(BackendMsg::Error(format!(
                "selected workspace {target_id} is no longer available"
            )));
            return;
        };
        Some(ws)
    } else if let Some(pref) = subs.preferred_workspace.as_deref() {
        let Some(ws) = workspaces
            .iter()
            .find(|w| w.slug == pref || w.workspace_id.to_string() == pref)
        else {
            let _ = tx.send(BackendMsg::Error(format!("workspace '{pref}' not found")));
            return;
        };
        Some(ws)
    } else {
        workspaces.first()
    };

    if let Some(ws) = selected_ws {
        let ws_id = ws.workspace_id;
        subs.selected_workspace_id = Some(ws_id);
        let _ = replace_sub(
            conn,
            &mut subs.workspace,
            SomadSubscriptionTarget::Workspace {
                workspace_id: ws_id,
            },
            0,
        )
        .await;
        let _ = conn
            .subscribe(
                SomadSubscriptionTarget::Automation {
                    workspace_id: ws_id,
                },
                None,
                0,
            )
            .await;

        if let Ok(projects) = conn.list_projects(ws_id).await {
            if reset_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            let _ = tx.send(BackendMsg::WorkspaceListed {
                epoch,
                workspace: ws.clone(),
                projects: projects.clone(),
            });
            let mut chats = std::collections::BTreeMap::new();
            for proj in &projects {
                if let Ok(Some((binding, session))) =
                    conn.resolve_project_chat(proj.project_id).await
                {
                    if reset_epoch.load(Ordering::Acquire) != epoch {
                        return;
                    }
                    chats.insert(proj.project_id, (binding, session));
                }
            }
            let _ = tx.send(BackendMsg::ProjectChatsResolved { epoch, chats });
            let target_proj = subs
                .selected_project_id
                .and_then(|pid| projects.iter().find(|p| p.project_id == pid))
                .or_else(|| {
                    if subs.selected_project_id.is_none() {
                        projects.first()
                    } else {
                        None
                    }
                });
            if let Some(proj) = target_proj {
                subs.selected_project_id = Some(proj.project_id);
                let _ = replace_sub(
                    conn,
                    &mut subs.project,
                    SomadSubscriptionTarget::Project {
                        project_id: proj.project_id,
                    },
                    0,
                )
                .await;
            }
        }

        if let Ok(sessions) = conn.list_sessions(Some(ws_id), 50).await {
            if reset_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            // Send metadata only with request epoch so stale refreshes never leak after reset.
            let _ = tx.send(BackendMsg::SessionsListed {
                epoch,
                sessions: sessions.clone(),
            });
            if let Some(first) = sessions.first()
                && subs.thread.is_none()
            {
                let _ = replace_sub(
                    conn,
                    &mut subs.thread,
                    SomadSubscriptionTarget::Thread {
                        thread_id: first.thread_id,
                    },
                    64,
                )
                .await;
            }
        }

        if reset_epoch.load(Ordering::Acquire) != epoch {
            return;
        }
        load_docs(conn, tx, epoch, reset_epoch, Some(ws_id)).await;
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_cmd(
    conn: &HostConnection,
    tx: &mpsc::UnboundedSender<BackendMsg>,
    cmd: BackendCmd,
    reset_epoch: &AtomicU64,
    subs: &mut ActiveSubs,
) {
    match cmd {
        BackendCmd::RefreshAll { epoch: _ } | BackendCmd::Reconnect => {
            let epoch = reset_epoch.load(Ordering::Acquire);
            bootstrap_initial(conn, tx, epoch, reset_epoch, subs).await;
        }
        BackendCmd::LoadProfilesSpaces => {
            let mut active_profile_id: Option<uuid::Uuid> = None;
            if let Ok(synapse::somad::SomadResponse::Profiles { profiles, .. }) =
                conn.list_profiles().await
            {
                active_profile_id = profiles.first().map(|p| p.profile_id);
                let mut all_spaces = Vec::new();
                for p in &profiles {
                    if let Ok(synapse::somad::SomadResponse::Spaces { spaces, .. }) =
                        conn.list_spaces(p.profile_id).await
                    {
                        for s in spaces {
                            all_spaces.push(synapse::somad::CatalogSpaceEntry {
                                profile_id: s.profile_id,
                                space_id: s.space_id,
                                name: s.name,
                                cue: s.cue,
                                accent_token: s.accent_token,
                                sort_order: s.sort_order,
                                layout_revision: s.layout_revision,
                                source_host_ids: Vec::new(),
                                visible_counts: synapse::somad::CatalogCounts::default(),
                            });
                        }
                    }
                }
                let _ = tx.send(BackendMsg::ProfilesLoaded {
                    profiles,
                    all_spaces,
                });
            }
            if let Ok(synapse::somad::SomadResponse::Catalog {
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
                ..
            }) = conn
                .get_catalog(active_profile_id, std::collections::BTreeMap::new(), true)
                .await
            {
                let _ = tx.send(BackendMsg::Snapshot(SomadSnapshot::Catalog {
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
                }));
            }
            let _ = replace_sub(
                conn,
                &mut subs.catalog,
                SomadSubscriptionTarget::Catalog {
                    profile_id: active_profile_id,
                    workspaces_by_host: std::collections::BTreeMap::new(),
                },
                0,
            )
            .await;
        }
        BackendCmd::ResubscribeCatalog {
            profile_id,
            space_id: _,
            fence_epoch,
        } => {
            subs.selected_profile_id = profile_id;
            let _ = replace_sub(
                conn,
                &mut subs.catalog,
                SomadSubscriptionTarget::Catalog {
                    profile_id,
                    workspaces_by_host: std::collections::BTreeMap::new(),
                },
                0,
            )
            .await;
            if let Ok(synapse::somad::SomadResponse::Catalog {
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
                ..
            }) = conn
                .get_catalog(profile_id, std::collections::BTreeMap::new(), true)
                .await
            {
                let _ = tx.send(BackendMsg::CatalogResnapshot {
                    fence_epoch,
                    snapshot: SomadSnapshot::Catalog {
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
                    },
                });
            }
        }
        BackendCmd::RevalidateThread {
            thread_id,
            fence_epoch,
        } => {
            let authorized = match conn.get_thread_history(thread_id, None, 1).await {
                Ok(_) => Some(true),
                Err(ClientError::Server(frame))
                    if matches!(frame.code, ErrorCode::Forbidden | ErrorCode::NotFound) =>
                {
                    Some(false)
                }
                Err(_) => None,
            };
            let _ = tx.send(BackendMsg::ThreadRevalidated {
                fence_epoch,
                thread_id,
                authorized,
            });
        }
        BackendCmd::OpenBotView {
            profile_id,
            host_id,
            bot_id,
            selection_generation,
            direct_chat_allowed,
            fence_epoch,
        } => {
            // Only query/subscribe to MainThread when direct chat is allowed (`Finding 7`).
            let inspector = if direct_chat_allowed {
                let selection = synapse::somad::InspectorSelection::MainThread { thread_id: None };
                let snap = match conn
                    .get_bot_inspector_snapshot(
                        profile_id,
                        host_id,
                        bot_id,
                        selection_generation,
                        selection.clone(),
                    )
                    .await
                {
                    Ok(synapse::somad::SomadResponse::BotInspectorSnapshot { snapshot }) => {
                        Some(snapshot)
                    }
                    _ => None,
                };
                let _ = replace_sub(
                    conn,
                    &mut subs.bot_inspector,
                    SomadSubscriptionTarget::BotInspector {
                        profile_id,
                        target_host_id: host_id,
                        bot_id,
                        selection_generation,
                        selection,
                    },
                    0,
                )
                .await;
                snap
            } else {
                if let Some(old) = subs.bot_inspector.take() {
                    let _ = old.unsubscribe().await;
                }
                None
            };
            let assigned_tasks = match conn
                .get_bot_assigned_tasks(profile_id, host_id, bot_id)
                .await
            {
                Ok(synapse::somad::SomadResponse::BotAssignedTasks { tasks }) => Some(tasks),
                _ => None,
            };
            let config = match conn.get_bot_config(profile_id, host_id, bot_id).await {
                Ok(synapse::somad::SomadResponse::BotConfig { config }) => Some(config),
                _ => None,
            };
            let _ = tx.send(BackendMsg::BotViewLoaded {
                fence_epoch,
                inspector,
                assigned_tasks,
                config,
            });
        }
        BackendCmd::LoadNodePanel {
            profile_id,
            host_id,
            fence_epoch,
        } => {
            if let Ok(synapse::somad::SomadResponse::NodePanel { panel }) =
                conn.get_node_panel(profile_id, host_id).await
            {
                let _ = tx.send(BackendMsg::NodePanelLoaded { fence_epoch, panel });
            }
        }
        BackendCmd::RevalidateBot {
            profile_id,
            host_id,
            bot_id,
            fence_epoch,
        } => {
            let authorized = if let Some(pid) = profile_id {
                match conn.get_bot_config(pid, host_id, bot_id).await {
                    Ok(_) => Some(true),
                    Err(ClientError::Server(frame))
                        if matches!(frame.code, ErrorCode::Forbidden | ErrorCode::NotFound) =>
                    {
                        Some(false)
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            let _ = tx.send(BackendMsg::BotRevalidated {
                fence_epoch,
                host_id,
                bot_id,
                authorized,
            });
        }
        BackendCmd::SelectWorkspace { workspace_id } => {
            let epoch = reset_epoch.load(Ordering::Acquire);
            if subs.selected_workspace_id != Some(workspace_id) {
                subs.selected_workspace_id = Some(workspace_id);
                subs.selected_project_id = None;
            }
            let _ = replace_sub(
                conn,
                &mut subs.workspace,
                SomadSubscriptionTarget::Workspace { workspace_id },
                0,
            )
            .await;
            let _ = conn
                .subscribe(
                    SomadSubscriptionTarget::Automation { workspace_id },
                    None,
                    0,
                )
                .await;
            load_docs(conn, tx, epoch, reset_epoch, Some(workspace_id)).await;
        }
        BackendCmd::SelectProject { project_id } => {
            subs.selected_project_id = Some(project_id);
            if let Err(err) = replace_sub(
                conn,
                &mut subs.project,
                SomadSubscriptionTarget::Project { project_id },
                0,
            )
            .await
            {
                let _ = tx.send(BackendMsg::Error(format!("subscribe project: {err}")));
            }
        }
        BackendCmd::SelectIssue { issue_id } => {
            if let Err(err) = replace_sub(
                conn,
                &mut subs.issue,
                SomadSubscriptionTarget::Issue { issue_id },
                0,
            )
            .await
            {
                let _ = tx.send(BackendMsg::Error(format!("subscribe issue: {err}")));
            }
        }
        BackendCmd::SelectRunLog { run_id } => {
            if let Err(err) = replace_sub(
                conn,
                &mut subs.run_log,
                SomadSubscriptionTarget::RunLog { run_id },
                0,
            )
            .await
            {
                let _ = tx.send(BackendMsg::Error(format!("subscribe run_log: {err}")));
            }
        }
        BackendCmd::SelectThread { thread_id } => {
            if let Err(err) = replace_sub(
                conn,
                &mut subs.thread,
                SomadSubscriptionTarget::Thread { thread_id },
                64,
            )
            .await
            {
                let _ = tx.send(BackendMsg::Error(format!("subscribe thread: {err}")));
            }
        }
        BackendCmd::PreviewTransition {
            issue_id,
            to_status,
        } => match conn.preview_transition(issue_id, to_status).await {
            Ok(preview) => {
                let _ = tx.send(BackendMsg::TransitionPreview(preview));
            }
            Err(err) => {
                let _ = tx.send(BackendMsg::Error(format!("preview_transition: {err}")));
            }
        },
        BackendCmd::TransitionIssue {
            command_id,
            issue_id,
            base_revision,
            to_status,
        } => {
            let res = conn
                .transition_issue(command_id, issue_id, base_revision, to_status)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(BackendMsg::TransitionDone {
                command_id,
                result: res,
            });
        }
        BackendCmd::CreateIssue {
            command_id,
            project_id,
            title,
            description,
            priority,
            parent_id,
            stage,
        } => {
            let res = conn
                .create_issue(
                    command_id,
                    project_id,
                    title,
                    description,
                    priority,
                    parent_id,
                    stage,
                )
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(BackendMsg::CreateIssueDone {
                command_id,
                result: res,
            });
        }
        BackendCmd::AddComment {
            command_id,
            issue_id,
            parent_comment_id,
            body,
        } => {
            let res = conn
                .add_comment(command_id, issue_id, parent_comment_id, body, Vec::new())
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(BackendMsg::CommentDone {
                command_id,
                result: res,
            });
        }
        BackendCmd::CreatePeerHandoff {
            command_id,
            direction,
            to,
            issue_id,
        } => {
            let res = conn
                .create_peer_handoff(command_id, direction, to, issue_id)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(BackendMsg::HandoffDone {
                command_id,
                result: res,
            });
        }
        BackendCmd::ReviewPeerHandoff {
            command_id,
            handoff_id,
            challenge_id,
            accept,
        } => {
            let res = conn
                .review_peer_handoff(command_id, handoff_id, challenge_id, accept)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(BackendMsg::HandoffDone {
                command_id,
                result: res,
            });
        }
        BackendCmd::ApplyInboxMutation {
            command_id,
            mutation,
        } => {
            let res = conn
                .apply_inbox_mutation(command_id, mutation)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(BackendMsg::InboxMutationDone {
                command_id,
                result: res,
            });
        }
        BackendCmd::SendChat {
            key,
            command_id,
            thread_id,
            text,
        } => {
            let outcome = match conn
                .send_chat_message(command_id, thread_id, text.clone())
                .await
            {
                Ok((turn_id, sequence)) => ChatSendOutcome::Accepted { turn_id, sequence },
                Err(err) if is_unknown_delivery(&err) => ChatSendOutcome::Unknown(format!(
                    "lost ack / timeout ({err}); reconcile before resend"
                )),
                Err(err) => ChatSendOutcome::Rejected(err.to_string()),
            };
            let _ = tx.send(BackendMsg::ChatResult {
                key,
                command_id,
                text,
                result: outcome,
            });
        }
        BackendCmd::DecideApproval {
            command_id,
            approval_id,
            base_revision,
            decision,
        } => {
            let outcome = match conn
                .decide_approval(command_id, approval_id, base_revision, decision)
                .await
            {
                Ok(record) => ApprovalSendOutcome::Decided(record),
                Err(err) if is_unknown_delivery(&err) => ApprovalSendOutcome::Unknown(format!(
                    "outcome unknown ({err}); refreshing approval"
                )),
                Err(err) => ApprovalSendOutcome::Rejected(err.to_string()),
            };
            let _ = tx.send(BackendMsg::ApprovalResult {
                approval_id,
                outcome,
            });
        }
        BackendCmd::RefreshApproval { approval_id } => {
            let res = conn
                .get_approval(approval_id)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(BackendMsg::ApprovalRefreshed {
                approval_id,
                result: res,
            });
        }
        BackendCmd::LoadDocs {
            epoch,
            workspace_id,
        } => {
            load_docs(conn, tx, epoch, reset_epoch, workspace_id).await;
        }
    }
}

async fn load_docs(
    conn: &HostConnection,
    tx: &mpsc::UnboundedSender<BackendMsg>,
    epoch: u64,
    reset_epoch: &AtomicU64,
    workspace_id: Option<WorkspaceId>,
) {
    if reset_epoch.load(Ordering::Acquire) != epoch {
        return;
    }
    match conn.gateway_list_mounts().await {
        Ok(mounts) => {
            if reset_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            let docs = conn
                .gateway_list_docs(workspace_id, None, None, None)
                .await
                .unwrap_or_default();
            if reset_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            let _ = tx.send(BackendMsg::DocsLoaded {
                epoch,
                workspace_id,
                mounts: mounts.into_iter().map(|m| m.to_string()).collect(),
                docs,
                unavailable: None,
            });
        }
        Err(ClientError::Server(ref f)) if f.code == ErrorCode::EngramUnavailable => {
            if reset_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            let _ = tx.send(BackendMsg::DocsLoaded {
                epoch,
                workspace_id,
                mounts: Vec::new(),
                docs: Vec::new(),
                unavailable: Some("engram unavailable".to_owned()),
            });
        }
        Err(err) => {
            if reset_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            let _ = tx.send(BackendMsg::DocsLoaded {
                epoch,
                workspace_id,
                mounts: Vec::new(),
                docs: Vec::new(),
                unavailable: Some(err.to_string()),
            });
        }
    }
}

fn send_connect_error(tx: &mpsc::UnboundedSender<BackendMsg>, err: &ClientError) {
    let is_denied = matches!(
        &err,
        ClientError::Server(f)
            if matches!(
                f.code,
                ErrorCode::Unauthenticated
                    | ErrorCode::Forbidden
                    | ErrorCode::InvalidPairingCode
                    | ErrorCode::VersionMismatch
                    | ErrorCode::WrongService
            )
    ) || matches!(err, ClientError::Tls(_));
    if is_denied {
        let _ = tx.send(BackendMsg::Denied {
            reason: err.to_string(),
        });
    } else {
        let _ = tx.send(BackendMsg::Offline {
            reason: err.to_string(),
        });
    }
}

fn is_unknown_delivery(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Timeout
            | ClientError::Disconnected
            | ClientError::Closed
            | ClientError::Transport(_)
    ) || matches!(err, ClientError::Server(f) if f.code == ErrorCode::TimedOut)
}

/// Helper to generate a fresh `UUIDv7` command id.
pub fn fresh_cmd_id() -> CommandId {
    new_command_id()
}
