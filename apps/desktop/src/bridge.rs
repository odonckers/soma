//! Async `soma-client` bridge feeding live snapshots and events into Soma Desktop.
//!
//! Strictly consumes `soma-client` and `synapse` — zero direct `somad` or `engram` imports.

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use soma_client::{ClientError, ConnectionEvent, HostConnection, ProjectionState};
use synapse::error::ErrorCode;
use synapse::somad::{
    AutopilotRecord, BotDescriptor, GatewayDocSummary, HostDescriptor, IssueRecord, ProjectRecord,
    SessionRecord, SomadEvent, SomadSubscriptionTarget, SquadRecord, WorkflowDefinition,
    WorkspaceRecord,
};

use crate::node::{ManagedSomaProcess, NodeLifecycleState, attach_or_spawn};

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
        squads: Vec<SquadRecord>,
        autopilots: Vec<AutopilotRecord>,
        sessions: Vec<SessionRecord>,
        mounts: Vec<String>,
        docs: Vec<GatewayDocSummary>,
        engram_available: bool,
        engram_note: Option<String>,
    },
    LiveEvent(SomadEvent),
    Reconnecting {
        attempt: usize,
        reason: String,
    },
    Reconnected,
    StateReset,
    Error(String),
}

/// Handle to the background node runtime and connection.
pub struct SomaBridge {
    pub rx: mpsc::Receiver<BridgeEvent>,
    managed_proc: Option<ManagedSomaProcess>,
    _runtime: tokio::runtime::Runtime,
}

impl SomaBridge {
    /// Starts the background runtime, attaches to or spawns the local Soma Node,
    /// loads the initial snapshot via `soma-client`, and subscribes to live events.
    pub fn start(state_dir: PathBuf, socket_path: PathBuf, no_engram: bool) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("soma-desktop-io")
            .build()
            .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

        let (tx, rx) = mpsc::channel();
        let (proc_tx, proc_rx) = mpsc::channel();

        let _ = tx.send(BridgeEvent::Lifecycle(NodeLifecycleState::Probing));

        runtime.spawn(async move {
            let (lifecycle, conn_opt, proc_opt) =
                attach_or_spawn(&state_dir, &socket_path, no_engram, Duration::from_secs(3)).await;
            let _ = proc_tx.send(proc_opt);
            let _ = tx.send(BridgeEvent::Lifecycle(lifecycle));

            let Some(conn) = conn_opt else {
                return;
            };

            if let Err(err) = sync_and_stream(conn, &tx).await {
                let _ = tx.send(BridgeEvent::Error(err.to_string()));
            }
        });

        let managed_proc = proc_rx.recv_timeout(Duration::from_secs(12)).ok().flatten();

        Ok(Self {
            rx,
            managed_proc,
            _runtime: runtime,
        })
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

    #[must_use]
    pub const fn has_managed_process(&self) -> bool {
        self.managed_proc.is_some()
    }
}

async fn sync_and_stream(
    conn: HostConnection,
    tx: &mpsc::Sender<BridgeEvent>,
) -> Result<(), ClientError> {
    let hosts = conn.list_hosts().await.unwrap_or_default();
    let bots = conn.list_bots().await.unwrap_or_default();
    let workspaces = conn.list_workspaces().await.unwrap_or_default();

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
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    if let ProjectionState::Project(proj_state) = sub.state() {
                        issues.extend(proj_state.issues.values().cloned());
                    }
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
        if let Ok(ws_sessions) = conn.list_sessions(Some(ws.workspace_id), 50).await {
            sessions.extend(ws_sessions);
        }
    }

    let (mounts, docs, engram_available, engram_note) = match conn.gateway_list_mounts().await {
        Ok(m) => {
            let ws_id = workspaces.first().map(|w| w.workspace_id);
            let docs = conn
                .gateway_list_docs(ws_id, None, None, None)
                .await
                .unwrap_or_default();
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

    let _ = tx.send(BridgeEvent::SyncSnapshot {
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
    });

    let _dir_sub = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 0)
        .await;
    let _inbox_sub = conn
        .subscribe(SomadSubscriptionTarget::Inbox, None, 0)
        .await;
    let _approvals_sub = conn
        .subscribe(SomadSubscriptionTarget::Approvals, None, 0)
        .await;

    let mut events = conn.subscribe_events();
    loop {
        match events.recv().await {
            Ok(ConnectionEvent::Event { event, .. }) => {
                let _ = tx.send(BridgeEvent::LiveEvent(event));
            }
            Ok(ConnectionEvent::Reconnecting {
                attempt,
                last_error,
            }) => {
                let _ = tx.send(BridgeEvent::Reconnecting {
                    attempt,
                    reason: last_error,
                });
            }
            Ok(ConnectionEvent::Connected(_)) => {
                let _ = tx.send(BridgeEvent::Reconnected);
            }
            Ok(ConnectionEvent::StateReset { .. }) => {
                let _ = tx.send(BridgeEvent::StateReset);
            }
            Ok(ConnectionEvent::Closed) | Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                break;
            }
            _ => {}
        }
    }

    Ok(())
}
