#![allow(dead_code)]
//! Async `soma-client` bridge feeding live snapshots, events, and commands for Soma Desktop.
//!
//! Strictly consumes `soma-client` and `synapse` — zero direct `somad` or `engram` imports.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use soma_client::{ClientError, ConnectionEvent, HostConnection, ProjectionState};
use synapse::error::ErrorCode;
use synapse::handshake::ServerHello;
use synapse::ids::{
    ApprovalId, CommandId, DocId, IssueId, ProjectId, RunId, ThreadId, WorkspaceId,
};
use synapse::replay::ResyncReason;
use synapse::somad::{
    ApprovalDecision, ApprovalRecord, AutopilotRecord, BotDescriptor, GatewayDocSummary,
    HostDescriptor, InboxItem, InboxMutation, IssuePriority, IssueRecord, ProjectChatBinding,
    ProjectRecord, RunLogLine, SessionRecord, SomadEvent, SomadSnapshot, SomadSubscriptionTarget,
    SquadRecord, TaskRunRecord, WorkflowDefinition, WorkspaceRecord,
};
use tokio::sync::mpsc as tokio_mpsc;

use crate::node::{ManagedSomaProcess, NodeLifecycleState, attach_or_spawn};

/// Outbound commands sent from the GPUI UI thread to the background `soma-client` runtime.
#[derive(Debug)]
pub enum BridgeCommand {
    DecideApproval {
        command_id: CommandId,
        approval_id: ApprovalId,
        base_revision: u64,
        decision: ApprovalDecision,
    },
    SendChatMessage {
        command_id: CommandId,
        thread_id: ThreadId,
        text: String,
    },
    CreateIssue {
        command_id: CommandId,
        project_id: ProjectId,
        title: String,
        description: String,
        priority: IssuePriority,
    },
    TransitionIssue {
        command_id: CommandId,
        issue_id: IssueId,
        base_revision: u64,
        to_status: String,
    },
    PreviewTransition {
        issue_id: IssueId,
        base_revision: u64,
        from_status: String,
        to_status: String,
    },
    LoadDoc {
        doc_id: DocId,
        workspace_id: Option<WorkspaceId>,
    },
    ApplyInboxMutation {
        command_id: CommandId,
        mutation: InboxMutation,
    },
    SubscribeIssue {
        issue_id: IssueId,
    },
    UnsubscribeIssue {
        issue_id: IssueId,
    },
    SubscribeRunLog {
        run_id: RunId,
    },
    UnsubscribeRunLog {
        run_id: RunId,
    },
    SubscribeThread {
        thread_id: ThreadId,
    },
    ResubscribeCatalog {
        profile_id: Option<uuid::Uuid>,
        fence_epoch: u64,
    },
    RevalidateThread {
        thread_id: ThreadId,
        fence_epoch: u64,
    },
    RevalidateBot {
        profile_id: Option<uuid::Uuid>,
        host_id: synapse::ids::HostId,
        bot_id: synapse::ids::BotId,
        fence_epoch: u64,
    },
    Resync,
}

/// Messages sent from the background Tokio runtime to the GPUI UI thread.
#[derive(Debug)]
pub enum BridgeEvent {
    Lifecycle(NodeLifecycleState),
    SyncSnapshot {
        hosts: Vec<HostDescriptor>,
        bots: Vec<BotDescriptor>,
        workspaces: Vec<WorkspaceRecord>,
        projects: Vec<ProjectRecord>,
        workflows: Vec<WorkflowDefinition>,
        issues: Vec<IssueRecord>,
        inbox_items: Vec<InboxItem>,
        approvals: Vec<ApprovalRecord>,
        squads: Vec<SquadRecord>,
        autopilots: Vec<AutopilotRecord>,
        sessions: Vec<SessionRecord>,
        project_chats: std::collections::BTreeMap<ProjectId, (ProjectChatBinding, SessionRecord)>,
        mounts: Vec<String>,
        docs: Vec<GatewayDocSummary>,
        engram_available: bool,
        engram_note: Option<String>,
    },
    LiveSnapshot(SomadSnapshot),
    LiveEvent(SomadEvent),
    RunLogSnapshot {
        run: TaskRunRecord,
        lines: Vec<RunLogLine>,
        evicted_through: u64,
    },
    TransitionPreview {
        epoch: u64,
        issue_id: IssueId,
        base_revision: u64,
        from_status: String,
        to_status: String,
        starts_run: bool,
        allowed: bool,
        reason: Option<String>,
    },
    DocLoaded {
        doc: GatewayDocSummary,
    },
    ApprovalDecided {
        approval: ApprovalRecord,
    },
    ApprovalDecisionFailed {
        approval_id: ApprovalId,
        error: String,
    },
    ChatAccepted {
        command_id: CommandId,
        thread_id: ThreadId,
    },
    ChatFailed {
        command_id: CommandId,
        thread_id: ThreadId,
        error: String,
        unknown_outcome: bool,
    },
    CreateIssueSucceeded {
        command_id: CommandId,
        issue: IssueRecord,
    },
    CreateIssueFailed {
        command_id: CommandId,
        error: String,
        unknown_outcome: bool,
        not_sent: bool,
    },
    Reconnecting {
        attempt: usize,
        reason: String,
    },
    Reconnected(Box<ServerHello>),
    ProfilesLoaded {
        profiles: Vec<synapse::somad::ProfileSummary>,
        all_spaces: Vec<synapse::somad::CatalogSpaceEntry>,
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
        host_id: synapse::ids::HostId,
        bot_id: synapse::ids::BotId,
        authorized: Option<bool>,
    },
    StateReset,
    VisibilityRevoked,
    Error(String),
}

/// Handle to the background node runtime and connection.
pub struct SomaBridge {
    pub rx: mpsc::Receiver<BridgeEvent>,
    cmd_tx: tokio_mpsc::UnboundedSender<(u64, BridgeCommand)>,
    synced_flag: Arc<AtomicBool>,
    epoch: Arc<AtomicU64>,
    managed_proc: Option<ManagedSomaProcess>,
    _runtime: tokio::runtime::Runtime,
}

impl SomaBridge {
    /// Starts the background runtime, attaches to or spawns the local Soma Node,
    /// loads the initial snapshot via `soma-client`, and subscribes to live events.
    pub fn start(
        state_dir: PathBuf,
        socket_path: PathBuf,
        no_engram: bool,
    ) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("soma-desktop-io")
            .build()
            .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

        let (tx, rx) = mpsc::channel();
        let (cmd_tx, mut cmd_rx) = tokio_mpsc::unbounded_channel();
        let (proc_tx, proc_rx) = mpsc::channel();
        let synced_flag = Arc::new(AtomicBool::new(false));
        let epoch = Arc::new(AtomicU64::new(0));
        let synced_bg = Arc::clone(&synced_flag);
        let epoch_bg = Arc::clone(&epoch);

        let _ = tx.send(BridgeEvent::Lifecycle(NodeLifecycleState::Probing));

        runtime.spawn(async move {
            let (lifecycle, conn_opt, proc_opt) =
                attach_or_spawn(&state_dir, &socket_path, no_engram, Duration::from_secs(3)).await;
            let _ = proc_tx.send(proc_opt);
            let _ = tx.send(BridgeEvent::Lifecycle(lifecycle));

            let Some(conn) = conn_opt else {
                loop {
                    match cmd_rx.recv().await {
                        Some((_, BridgeCommand::Resync)) => {
                            let _ = tx.send(BridgeEvent::Lifecycle(NodeLifecycleState::Probing));
                            let (retry_lifecycle, retry_conn, retry_proc) = attach_or_spawn(
                                &state_dir,
                                &socket_path,
                                no_engram,
                                Duration::from_secs(3),
                            )
                            .await;
                            let _ = tx.send(BridgeEvent::Lifecycle(retry_lifecycle));
                            if let Some(c) = retry_conn {
                                let _managed = retry_proc;
                                if let Err(err) =
                                    sync_and_stream(c, &tx, &mut cmd_rx, &synced_bg, &epoch_bg)
                                        .await
                                {
                                    let _ = tx.send(BridgeEvent::Error(err.to_string()));
                                }
                                return;
                            }
                        }
                        Some(_) => {
                            let _ = tx.send(BridgeEvent::Error(
                                "Not connected to local Soma Node — retry attach first.".to_owned(),
                            ));
                        }
                        None => return,
                    }
                }
            };

            if let Err(err) = sync_and_stream(conn, &tx, &mut cmd_rx, &synced_bg, &epoch_bg).await {
                let _ = tx.send(BridgeEvent::Error(err.to_string()));
            }
        });

        let managed_proc = proc_rx.recv_timeout(Duration::from_secs(12)).ok().flatten();

        Ok(Self {
            rx,
            cmd_tx,
            synced_flag,
            epoch,
            managed_proc,
            _runtime: runtime,
        })
    }

    /// Returns the current connection sync epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Sends an outbound RPC/subscription command to the background runtime.
    /// Rejects mutating commands immediately while the current connection is not synced.
    pub fn send(&self, cmd: BridgeCommand) -> Result<(), String> {
        let is_mutation = matches!(
            cmd,
            BridgeCommand::DecideApproval { .. }
                | BridgeCommand::SendChatMessage { .. }
                | BridgeCommand::CreateIssue { .. }
                | BridgeCommand::PreviewTransition { .. }
                | BridgeCommand::TransitionIssue { .. }
                | BridgeCommand::ApplyInboxMutation { .. }
        );
        if is_mutation && !self.synced_flag.load(Ordering::Acquire) {
            return Err("Connection is resyncing — mutation rejected until synced.".to_owned());
        }
        let current_epoch = self.epoch.load(Ordering::Acquire);
        self.cmd_tx
            .send((current_epoch, cmd))
            .map_err(|e| format!("bridge command channel closed: {e}"))
    }

    /// Stops the managed `soma` process (never stops an `ExternalService`).
    pub fn stop_managed(&mut self) {
        if let Some(mut proc) = self.managed_proc.take() {
            proc.stop();
        }
    }

    /// Detaches from the managed `soma` process, leaving it running.
    pub fn detach_managed(&mut self) {
        if let Some(proc) = self.managed_proc.take() {
            proc.detach();
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn fetch_and_send_snapshot(
    conn: &HostConnection,
    tx: &mpsc::Sender<BridgeEvent>,
) -> (
    Vec<soma_client::SubscriptionHandle>,
    Option<soma_client::SubscriptionHandle>,
    std::collections::BTreeMap<ThreadId, soma_client::SubscriptionHandle>,
) {
    let hosts = conn.list_hosts().await.unwrap_or_default();
    let bots = conn.list_bots().await.unwrap_or_default();
    let workspaces = conn.list_workspaces().await.unwrap_or_default();

    let mut subs = Vec::new();
    let mut projects = Vec::new();
    let mut workflows = Vec::new();
    let mut issues = Vec::new();
    let mut squads = Vec::new();
    let mut autopilots = Vec::new();
    let mut sessions = Vec::new();

    for ws in &workspaces {
        if let Ok(ws_projects) = conn.list_projects(ws.workspace_id).await {
            for p in &ws_projects {
                if let Ok(wf) = conn.get_workflow(p.project_id).await {
                    workflows.push(wf);
                }
                if let Ok(sub) = conn
                    .subscribe(
                        SomadSubscriptionTarget::Project {
                            project_id: p.project_id,
                        },
                        None,
                        0,
                    )
                    .await
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if let ProjectionState::Project(proj_state) = sub.state() {
                        issues.extend(proj_state.issues.values().cloned());
                    }
                    subs.push(sub);
                }
            }
            projects.extend(ws_projects);
        }
        if let Ok(ws_squads) = conn.list_squads(ws.workspace_id).await {
            squads.extend(ws_squads);
        }
        if let Ok(ws_autos) = conn.list_autopilots(ws.workspace_id).await {
            autopilots.extend(ws_autos);
        }
    }
    if let Ok(all_sessions) = conn.list_sessions(None, 50).await {
        let mut seen = std::collections::BTreeSet::new();
        for s in all_sessions {
            if seen.insert(s.session_id) {
                sessions.push(s);
            }
        }
    }

    let mut inbox_items = Vec::new();
    if let Ok(sub) = conn
        .subscribe(SomadSubscriptionTarget::Inbox, None, 0)
        .await
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let ProjectionState::Inbox(inbox) = sub.state() {
            inbox_items.extend(inbox.items.values().cloned());
        }
        subs.push(sub);
    }

    let mut approvals = Vec::new();
    if let Ok(sub) = conn
        .subscribe(SomadSubscriptionTarget::Approvals, None, 0)
        .await
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let ProjectionState::Approvals(app) = sub.state() {
            approvals.extend(app.approvals.values().cloned());
        }
        subs.push(sub);
    }

    if let Ok(sub) = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 0)
        .await
    {
        subs.push(sub);
    }

    // Load Profiles & subscribe to Catalog when `profiles_spaces` is active (ADR-0012).
    let mut active_profile_id: Option<uuid::Uuid> = None;
    if let Ok(synapse::somad::SomadResponse::Profiles { profiles, .. }) = conn.list_profiles().await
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
        let _ = tx.send(BridgeEvent::ProfilesLoaded {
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
        let _ = tx.send(BridgeEvent::LiveSnapshot(SomadSnapshot::Catalog {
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
    let catalog_sub = conn
        .subscribe_catalog(active_profile_id, std::collections::BTreeMap::new())
        .await
        .ok();

    let (mounts, docs, engram_available, engram_note) = match conn.gateway_list_mounts().await {
        Ok(m) => {
            let mut docs = Vec::new();
            let mut seen_docs = std::collections::HashSet::new();
            if workspaces.is_empty() {
                if let Ok(list) = conn.gateway_list_docs(None, None, None, None).await {
                    for doc in list {
                        if seen_docs.insert(doc.doc_id) {
                            docs.push(doc);
                        }
                    }
                }
            } else {
                for ws in &workspaces {
                    if let Ok(list) = conn
                        .gateway_list_docs(Some(ws.workspace_id), None, None, None)
                        .await
                    {
                        for doc in list {
                            if seen_docs.insert(doc.doc_id) {
                                docs.push(doc);
                            }
                        }
                    }
                }
            }
            for mount_id in &m {
                if let Ok(list) = conn
                    .gateway_list_docs(None, Some(*mount_id), None, None)
                    .await
                {
                    for doc in list {
                        if seen_docs.insert(doc.doc_id) {
                            docs.push(doc);
                        }
                    }
                }
            }
            (
                m.into_iter().map(|id| id.to_string()).collect(),
                docs,
                true,
                None,
            )
        }
        Err(ClientError::Server(ref f)) if f.code == ErrorCode::EngramUnavailable => (
            Vec::new(),
            Vec::new(),
            false,
            Some("engram unavailable".to_owned()),
        ),
        Err(err) => (Vec::new(), Vec::new(), false, Some(err.to_string())),
    };

    let mut thread_subs: std::collections::BTreeMap<ThreadId, soma_client::SubscriptionHandle> =
        std::collections::BTreeMap::new();
    for s in &sessions {
        if let Ok((session, turns)) = conn.get_thread_history(s.thread_id, None, 100).await {
            let _ = tx.send(BridgeEvent::LiveSnapshot(SomadSnapshot::Thread {
                session,
                turns,
                roster: None,
                scope_summary: None,
                live_presence: Vec::new(),
                turn_queue: Vec::new(),
            }));
        }
        if let Ok(sub) = conn
            .subscribe(
                SomadSubscriptionTarget::Thread {
                    thread_id: s.thread_id,
                },
                None,
                0,
            )
            .await
        {
            thread_subs.insert(s.thread_id, sub);
        }
    }

    let mut project_chats: std::collections::BTreeMap<
        ProjectId,
        (ProjectChatBinding, SessionRecord),
    > = std::collections::BTreeMap::new();
    for p in &projects {
        if let Ok(Some((binding, session, sub))) =
            conn.subscribe_project_chat(p.project_id, None, 0).await
        {
            if let Ok((hist_session, turns)) =
                conn.get_thread_history(binding.thread_id, None, 100).await
            {
                let _ = tx.send(BridgeEvent::LiveSnapshot(SomadSnapshot::Thread {
                    session: hist_session,
                    turns,
                    roster: None,
                    scope_summary: None,
                    live_presence: Vec::new(),
                    turn_queue: Vec::new(),
                }));
            }
            thread_subs.insert(binding.thread_id, sub);
            project_chats.insert(p.project_id, (binding, session));
        }
    }

    let _ = tx.send(BridgeEvent::SyncSnapshot {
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
    });

    (subs, catalog_sub, thread_subs)
}

async fn unsubscribe_all(subs: &mut Vec<soma_client::SubscriptionHandle>) {
    for sub in subs.drain(..) {
        let _ = sub.unsubscribe().await;
    }
}

#[allow(clippy::too_many_lines)]
async fn sync_and_stream(
    conn: HostConnection,
    tx: &mpsc::Sender<BridgeEvent>,
    cmd_rx: &mut tokio_mpsc::UnboundedReceiver<(u64, BridgeCommand)>,
    synced_flag: &AtomicBool,
    epoch: &AtomicU64,
) -> Result<(), ClientError> {
    let mut events = conn.subscribe_events();
    let (mut subs, mut catalog_sub, mut thread_subs) = fetch_and_send_snapshot(&conn, tx).await;
    let mut issue_subs: std::collections::BTreeMap<IssueId, soma_client::SubscriptionHandle> =
        std::collections::BTreeMap::new();
    let mut run_log_subs: std::collections::BTreeMap<RunId, soma_client::SubscriptionHandle> =
        std::collections::BTreeMap::new();
    synced_flag.store(true, Ordering::Release);

    loop {
        tokio::select! {
            item = cmd_rx.recv() => {
                let Some((cmd_epoch, cmd)) = item else {
                    break;
                };
                let is_synced = synced_flag.load(Ordering::Acquire);
                let current_epoch = epoch.load(Ordering::Acquire);
                let stale_or_unsynced = !is_synced || cmd_epoch != current_epoch;
                match cmd {
                    BridgeCommand::DecideApproval { command_id, approval_id, base_revision, decision } => {
                        if stale_or_unsynced {
                            let _ = tx.send(BridgeEvent::ApprovalDecisionFailed {
                                approval_id,
                                error: "Reconnect sync in progress — mutations blocked until synced.".to_owned(),
                            });
                            continue;
                        }
                        match conn.decide_approval(command_id, approval_id, base_revision, decision).await {
                            Ok(approval) => {
                                let _ = tx.send(BridgeEvent::ApprovalDecided { approval });
                            }
                            Err(err) => {
                                // Reconcile with authoritative server state before releasing any lock.
                                if let Ok(approval) = conn.get_approval(approval_id).await {
                                    let _ = tx.send(BridgeEvent::ApprovalDecided { approval });
                                } else {
                                    let _ = tx.send(BridgeEvent::ApprovalDecisionFailed {
                                        approval_id,
                                        error: err.to_string(),
                                    });
                                }
                            }
                        }
                    }
                    BridgeCommand::SendChatMessage { command_id, thread_id, text } => {
                        if stale_or_unsynced {
                            let _ = tx.send(BridgeEvent::ChatFailed {
                                command_id,
                                thread_id,
                                error: "Reconnect sync in progress — mutations blocked until synced.".to_owned(),
                                unknown_outcome: false,
                            });
                            continue;
                        }
                        match conn.send_chat_message(command_id, thread_id, text).await {
                            Ok(_) => {
                                let _ = tx.send(BridgeEvent::ChatAccepted { command_id, thread_id });
                            }
                            Err(err) => {
                                let unknown_outcome = matches!(err, ClientError::Timeout | ClientError::Disconnected);
                                let _ = tx.send(BridgeEvent::ChatFailed {
                                    command_id,
                                    thread_id,
                                    error: err.to_string(),
                                    unknown_outcome,
                                });
                            }
                        }
                    }
                    BridgeCommand::CreateIssue {
                        command_id,
                        project_id,
                        title,
                        description,
                        priority,
                    } => {
                        if stale_or_unsynced {
                            let _ = tx.send(BridgeEvent::CreateIssueFailed {
                                command_id,
                                error: "Reconnect sync in progress — issue creation blocked until synced."
                                    .to_owned(),
                                unknown_outcome: false,
                                not_sent: true,
                            });
                            continue;
                        }
                        match conn
                            .create_issue(command_id, project_id, title, description, priority, None, None)
                            .await
                        {
                            Ok(issue) => {
                                let _ = tx.send(BridgeEvent::CreateIssueSucceeded {
                                    command_id,
                                    issue,
                                });
                            }
                            Err(err) => {
                                let unknown_outcome =
                                    matches!(err, ClientError::Timeout | ClientError::Disconnected);
                                let _ = tx.send(BridgeEvent::CreateIssueFailed {
                                    command_id,
                                    error: err.to_string(),
                                    unknown_outcome,
                                    not_sent: false,
                                });
                            }
                        }
                    }
                    BridgeCommand::TransitionIssue { command_id, issue_id, base_revision, to_status } => {
                        if stale_or_unsynced {
                            let _ = tx.send(BridgeEvent::Error(
                                "Reconnect sync in progress — mutations blocked until synced.".to_owned(),
                            ));
                            continue;
                        }
                        if let Err(err) = conn.transition_issue(command_id, issue_id, base_revision, to_status).await {
                            let _ = tx.send(BridgeEvent::Error(format!("Issue move failed: {err}")));
                        }
                    }
                    BridgeCommand::PreviewTransition {
                        issue_id,
                        base_revision,
                        from_status,
                        to_status,
                    } => {
                        if stale_or_unsynced {
                            let _ = tx.send(BridgeEvent::TransitionPreview {
                                epoch: cmd_epoch,
                                issue_id,
                                base_revision,
                                from_status,
                                to_status,
                                starts_run: false,
                                allowed: false,
                                reason: Some("Connection resynced — please choose a move again.".to_owned()),
                            });
                            continue;
                        }
                        match conn.preview_transition(issue_id, to_status.clone()).await {
                            Ok(preview) => {
                                if preview.from_status == from_status {
                                    let _ = tx.send(BridgeEvent::TransitionPreview {
                                        epoch: cmd_epoch,
                                        issue_id,
                                        base_revision,
                                        from_status: preview.from_status,
                                        to_status,
                                        starts_run: preview.starts_run,
                                        allowed: true,
                                        reason: preview.handoff_bot.map(|b| format!("Hands off to bot {b}")),
                                    });
                                } else {
                                    let _ = tx.send(BridgeEvent::TransitionPreview {
                                        epoch: cmd_epoch,
                                        issue_id,
                                        base_revision,
                                        from_status,
                                        to_status,
                                        starts_run: false,
                                        allowed: false,
                                        reason: Some(format!(
                                            "issue moved to `{}` since you clicked; choose a new move",
                                            preview.from_status
                                        )),
                                    });
                                }
                            }
                            Err(err) => {
                                let _ = tx.send(BridgeEvent::TransitionPreview {
                                    epoch: cmd_epoch,
                                    issue_id,
                                    base_revision,
                                    from_status,
                                    to_status,
                                    starts_run: false,
                                    allowed: false,
                                    reason: Some(err.to_string()),
                                });
                            }
                        }
                    }
                    BridgeCommand::LoadDoc { doc_id, workspace_id } => {
                        match conn.gateway_get_doc(doc_id, workspace_id).await {
                            Ok(mut docs) => {
                                if let Some(doc) = docs.pop() {
                                    let _ = tx.send(BridgeEvent::DocLoaded { doc });
                                } else {
                                    let _ = tx.send(BridgeEvent::Error("Document not found.".to_owned()));
                                }
                            }
                            Err(err) => {
                                let _ = tx.send(BridgeEvent::Error(format!("Failed to load doc: {err}")));
                            }
                        }
                    }
                    BridgeCommand::ApplyInboxMutation { command_id, mutation } => {
                        if stale_or_unsynced {
                            let _ = tx.send(BridgeEvent::Error(
                                "Reconnect sync in progress — inbox mutation rejected.".to_owned(),
                            ));
                            continue;
                        }
                        match conn.apply_inbox_mutation(command_id, mutation).await {
                            Ok(item) => {
                                let _ = tx.send(BridgeEvent::LiveEvent(SomadEvent::InboxUpdated { item }));
                            }
                            Err(err) => {
                                let _ = tx.send(BridgeEvent::Error(format!("Inbox update failed: {err}")));
                            }
                        }
                    }
                    BridgeCommand::SubscribeIssue { issue_id } => {
                        if let Some(existing) = issue_subs.get(&issue_id) {
                            if let ProjectionState::Issue(iss) = existing.state()
                                && let Some(issue) = iss.issue
                            {
                                let _ = tx.send(BridgeEvent::LiveSnapshot(SomadSnapshot::Issue {
                                    issue,
                                    comments: iss.comments,
                                    runs: iss.runs.into_values().collect(),
                                }));
                            }
                            continue;
                        }
                        if let Ok(sub) = conn.subscribe(SomadSubscriptionTarget::Issue { issue_id }, None, 0).await {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            if let ProjectionState::Issue(iss) = sub.state()
                                && let Some(issue) = iss.issue
                            {
                                let _ = tx.send(BridgeEvent::LiveSnapshot(SomadSnapshot::Issue {
                                    issue,
                                    comments: iss.comments,
                                    runs: iss.runs.into_values().collect(),
                                }));
                            }
                            issue_subs.insert(issue_id, sub);
                        }
                    }
                    BridgeCommand::UnsubscribeIssue { issue_id } => {
                        if let Some(sub) = issue_subs.remove(&issue_id) {
                            let _ = sub.unsubscribe().await;
                        }
                    }
                    BridgeCommand::SubscribeRunLog { run_id } => {
                        if let Some(existing) = run_log_subs.get(&run_id) {
                            if let ProjectionState::RunLog(rl) = existing.state()
                                && let Some(run) = rl.run
                            {
                                let _ = tx.send(BridgeEvent::RunLogSnapshot {
                                    run,
                                    lines: rl.lines.into_values().collect(),
                                    evicted_through: rl.evicted_through,
                                });
                            }
                            continue;
                        }
                        if let Ok(sub) = conn.subscribe(SomadSubscriptionTarget::RunLog { run_id }, None, 0).await {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            if let ProjectionState::RunLog(rl) = sub.state()
                                && let Some(run) = rl.run
                            {
                                let _ = tx.send(BridgeEvent::RunLogSnapshot {
                                    run,
                                    lines: rl.lines.into_values().collect(),
                                    evicted_through: rl.evicted_through,
                                });
                            }
                            run_log_subs.insert(run_id, sub);
                        }
                    }
                    BridgeCommand::UnsubscribeRunLog { run_id } => {
                        if let Some(sub) = run_log_subs.remove(&run_id) {
                            let _ = sub.unsubscribe().await;
                        }
                    }
                    BridgeCommand::SubscribeThread { thread_id } => {
                        if let Ok((session, turns)) =
                            conn.get_thread_history(thread_id, None, 100).await
                        {
                            let _ = tx.send(BridgeEvent::LiveSnapshot(SomadSnapshot::Thread {
                                session,
                                turns,
                                roster: None,
                                scope_summary: None,
                                live_presence: Vec::new(),
                                turn_queue: Vec::new(),
                            }));
                        }
                        if let std::collections::btree_map::Entry::Vacant(e) =
                            thread_subs.entry(thread_id)
                            && let Ok(sub) = conn
                                .subscribe(SomadSubscriptionTarget::Thread { thread_id }, None, 0)
                                .await
                        {
                            e.insert(sub);
                        }
                    }
                    BridgeCommand::ResubscribeCatalog {
                        profile_id,
                        fence_epoch,
                    } => {
                        if let Some(old) = catalog_sub.take() {
                            let _ = old.unsubscribe().await;
                        }
                        if let Ok(sub) = conn
                            .subscribe_catalog(profile_id, std::collections::BTreeMap::new())
                            .await
                        {
                            catalog_sub = Some(sub);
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
                            .get_catalog(profile_id, std::collections::BTreeMap::new(), true)
                            .await
                        {
                            let _ = tx.send(BridgeEvent::CatalogResnapshot {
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
                    BridgeCommand::RevalidateThread {
                        thread_id,
                        fence_epoch,
                    } => {
                        let authorized = match conn.get_thread_history(thread_id, None, 1).await {
                            Ok(_) => Some(true),
                            Err(soma_client::ClientError::Server(frame))
                                if matches!(
                                    frame.code,
                                    synapse::error::ErrorCode::Forbidden
                                        | synapse::error::ErrorCode::NotFound
                                ) =>
                            {
                                Some(false)
                            }
                            Err(_) => None,
                        };
                        let _ = tx.send(BridgeEvent::ThreadRevalidated {
                            fence_epoch,
                            thread_id,
                            authorized,
                        });
                    }
                    BridgeCommand::RevalidateBot {
                        profile_id,
                        host_id,
                        bot_id,
                        fence_epoch,
                    } => {
                        let authorized = if let Some(pid) = profile_id {
                            match conn.get_bot_config(pid, host_id, bot_id).await {
                                Ok(_) => Some(true),
                                Err(soma_client::ClientError::Server(frame))
                                    if matches!(
                                        frame.code,
                                        synapse::error::ErrorCode::Forbidden
                                            | synapse::error::ErrorCode::NotFound
                                    ) =>
                                {
                                    Some(false)
                                }
                                Err(_) => None,
                            }
                        } else {
                            None
                        };
                        let _ = tx.send(BridgeEvent::BotRevalidated {
                            fence_epoch,
                            host_id,
                            bot_id,
                            authorized,
                        });
                    }
                    BridgeCommand::Resync => {
                        synced_flag.store(false, Ordering::Release);
                        epoch.fetch_add(1, Ordering::AcqRel);
                        for (_, sub) in std::mem::take(&mut issue_subs) {
                            let _ = sub.unsubscribe().await;
                        }
                        for (_, sub) in std::mem::take(&mut run_log_subs) {
                            let _ = sub.unsubscribe().await;
                        }
                        for (_, sub) in std::mem::take(&mut thread_subs) {
                            let _ = sub.unsubscribe().await;
                        }
                        if let Some(old) = catalog_sub.take() {
                            let _ = old.unsubscribe().await;
                        }
                        unsubscribe_all(&mut subs).await;
                        let (new_subs, new_catalog_sub, new_threads) =
                            fetch_and_send_snapshot(&conn, tx).await;
                        subs = new_subs;
                        catalog_sub = new_catalog_sub;
                        thread_subs = new_threads;
                        synced_flag.store(true, Ordering::Release);
                    }
                }
            }
            ev = events.recv() => {
                match ev {
                    Ok(ConnectionEvent::Snapshot { snapshot, .. }) => {
                        let _ = tx.send(BridgeEvent::LiveSnapshot(snapshot));
                    }
                    Ok(ConnectionEvent::Event { event, .. }) => {
                        let _ = tx.send(BridgeEvent::LiveEvent(event));
                    }
                    Ok(ConnectionEvent::Reconnecting { attempt, last_error }) => {
                        synced_flag.store(false, Ordering::Release);
                        epoch.fetch_add(1, Ordering::AcqRel);
                        let _ = tx.send(BridgeEvent::Reconnecting {
                            attempt,
                            reason: last_error,
                        });
                    }
                    Ok(ConnectionEvent::Connected(hello)) => {
                        synced_flag.store(false, Ordering::Release);
                        epoch.fetch_add(1, Ordering::AcqRel);
                        let _ = tx.send(BridgeEvent::Reconnected(Box::new(hello)));
                        // Keep existing SubscriptionHandles alive so the SDK's automatic
                        // resubscription owns each target exactly once (no duplicate streams).
                        let hosts = conn.list_hosts().await.unwrap_or_default();
                        let bots = conn.list_bots().await.unwrap_or_default();
                        let workspaces = conn.list_workspaces().await.unwrap_or_default();
                        let mut projects = Vec::new();
                        let mut workflows = Vec::new();
                        let mut squads = Vec::new();
                        let mut autopilots = Vec::new();
                        let mut sessions = Vec::new();
                        for ws in &workspaces {
                            if let Ok(ws_projects) = conn.list_projects(ws.workspace_id).await {
                                for p in &ws_projects {
                                    if let Ok(wf) = conn.get_workflow(p.project_id).await {
                                        workflows.push(wf);
                                    }
                                }
                                projects.extend(ws_projects);
                            }
                            if let Ok(ws_squads) = conn.list_squads(ws.workspace_id).await {
                                squads.extend(ws_squads);
                            }
                            if let Ok(ws_autos) = conn.list_autopilots(ws.workspace_id).await {
                                autopilots.extend(ws_autos);
                            }
                        }
                        if let Ok(all_sessions) = conn.list_sessions(None, 50).await {
                            let mut seen = std::collections::BTreeSet::new();
                            for s in all_sessions {
                                if seen.insert(s.session_id) {
                                    sessions.push(s);
                                }
                            }
                        }
                        for s in &sessions {
                            if let Ok((session, turns)) =
                                conn.get_thread_history(s.thread_id, None, 100).await
                            {
                                let _ = tx.send(BridgeEvent::LiveSnapshot(SomadSnapshot::Thread {
                                    session,
                                    turns,
                                    roster: None,
                                    scope_summary: None,
                                    live_presence: Vec::new(),
                                    turn_queue: Vec::new(),
                                }));
                            }
                        }
                        let (mounts, docs, engram_available, engram_note) =
                            match conn.gateway_list_mounts().await {
                                Ok(m) => {
                                    let mut docs = Vec::new();
                                    let mut seen_docs = std::collections::HashSet::new();
                                    if workspaces.is_empty() {
                                        if let Ok(list) =
                                            conn.gateway_list_docs(None, None, None, None).await
                                        {
                                            for doc in list {
                                                if seen_docs.insert(doc.doc_id) {
                                                    docs.push(doc);
                                                }
                                            }
                                        }
                                    } else {
                                        for ws in &workspaces {
                                            if let Ok(list) = conn
                                                .gateway_list_docs(
                                                    Some(ws.workspace_id),
                                                    None,
                                                    None,
                                                    None,
                                                )
                                                .await
                                            {
                                                for doc in list {
                                                    if seen_docs.insert(doc.doc_id) {
                                                        docs.push(doc);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    for mount_id in &m {
                                        if let Ok(list) = conn
                                            .gateway_list_docs(None, Some(*mount_id), None, None)
                                            .await
                                        {
                                            for doc in list {
                                                if seen_docs.insert(doc.doc_id) {
                                                    docs.push(doc);
                                                }
                                            }
                                        }
                                    }
                                    (
                                        m.into_iter().map(|id| id.to_string()).collect(),
                                        docs,
                                        true,
                                        None,
                                    )
                                }
                                Err(ClientError::Server(ref f))
                                    if f.code == ErrorCode::EngramUnavailable =>
                                {
                                    (
                                        Vec::new(),
                                        Vec::new(),
                                        false,
                                        Some("engram unavailable".to_owned()),
                                    )
                                }
                                Err(err) => (Vec::new(), Vec::new(), false, Some(err.to_string())),
                            };
                        let mut project_chats: std::collections::BTreeMap<
                            ProjectId,
                            (ProjectChatBinding, SessionRecord),
                        > = std::collections::BTreeMap::new();
                        for p in &projects {
                            if let Ok(Some((binding, session))) =
                                conn.resolve_project_chat(p.project_id).await
                            {
                                if let Ok((hist_session, turns)) =
                                    conn.get_thread_history(binding.thread_id, None, 100).await
                                {
                                    let _ = tx.send(BridgeEvent::LiveSnapshot(
                                        SomadSnapshot::Thread {
                                            session: hist_session,
                                            turns,
                                            roster: None,
                                            scope_summary: None,
                                            live_presence: Vec::new(),
                                            turn_queue: Vec::new(),
                                        },
                                    ));
                                }
                                project_chats.insert(p.project_id, (binding, session));
                            }
                        }
                        let _ = tx.send(BridgeEvent::SyncSnapshot {
                            hosts,
                            bots,
                            workspaces,
                            projects,
                            workflows,
                            issues: Vec::new(),
                            inbox_items: Vec::new(),
                            approvals: Vec::new(),
                            squads,
                            autopilots,
                            sessions,
                            project_chats,
                            mounts,
                            docs,
                            engram_available,
                            engram_note,
                        });
                        synced_flag.store(true, Ordering::Release);
                    }
                    Ok(ConnectionEvent::StateReset { .. }) => {
                        synced_flag.store(false, Ordering::Release);
                        epoch.fetch_add(1, Ordering::AcqRel);
                        let _ = tx.send(BridgeEvent::StateReset);
                        for (_, sub) in std::mem::take(&mut issue_subs) {
                            let _ = sub.unsubscribe().await;
                        }
                        for (_, sub) in std::mem::take(&mut run_log_subs) {
                            let _ = sub.unsubscribe().await;
                        }
                        for (_, sub) in std::mem::take(&mut thread_subs) {
                            let _ = sub.unsubscribe().await;
                        }
                        if let Some(old) = catalog_sub.take() {
                            let _ = old.unsubscribe().await;
                        }
                        unsubscribe_all(&mut subs).await;
                        let (new_subs, new_catalog_sub, new_threads) =
                            fetch_and_send_snapshot(&conn, tx).await;
                        subs = new_subs;
                        catalog_sub = new_catalog_sub;
                        thread_subs = new_threads;
                        synced_flag.store(true, Ordering::Release);
                    }
                    Ok(ConnectionEvent::Resync { reason: ResyncReason::VisibilityRevoked, .. }) => {
                        let _ = tx.send(BridgeEvent::VisibilityRevoked);
                    }
                    Ok(ConnectionEvent::Closed) | Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        synced_flag.store(false, Ordering::Release);
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}
