//! End-to-end integration tests for `soma-client` against real Unix socket and TCP/TLS
//! Synapse v0.1 `somad` loopback servers.
//!
//! Note: `crates/somad` is currently a stub and `soma-client` is forbidden from depending
//! on `somad` by `.ael/system.k` / `scripts/check_boundaries.py`. These tests exercise the
//! real wire protocol, binary framing, TLS handshake, mutual HMAC pairing, heartbeats,
//! reconnect/cursor resume, and projections over real OS sockets.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use soma_client::{
    ClientAuthConfig, ClientError, ConnectionEvent, HostConnection, HostEndpoint, ProjectionState,
    ReconnectPolicy, SomaClient, TlsClientConfig, TransportConfig, new_command_id, sha256_bytes,
};
use synapse::envelopes::{
    EventEnvelope, PongFrame, ResponseEnvelope, SnapshotEnvelope, SubscribedAck, UnsubscribedAck,
};
use synapse::error::{ErrorCode, ErrorFrame};
use synapse::framing::{MAX_FRAME_BYTES, MAX_HELLO_BYTES, encode_frame};
use synapse::handshake::{
    Capability, ClientAuth, FrameLimits, PairedDevice, ServerHello, ServerIdentity, ServiceKind,
    VisibilityGrantSummary, WIRE_MAJOR, client_pairing_proof, negotiate_capabilities,
    server_pairing_proof, verify_pairing_proof,
};
use synapse::ids::{
    AgentSlug, ApprovalId, AutopilotId, BotId, CertFingerprint, DaemonName, HostId, IssueId,
    IssueKey, ItemId, LogId, MountId, PersonId, ProjectId, QualifiedAddress, RequestId, RunId,
    Sequence, SessionId, SquadId, SubscriptionId, ThreadId, Timestamp, TurnId, WorkspaceId,
};
use synapse::somad::{
    ActivityEntry, ApprovalDecision, ApprovalRecord, ApprovalState, AutopilotRecord, BotDescriptor,
    EngramDocGatewayRequest, ExecutionMode, GatewayDocSummary, HandoffDirection, HandoffStatus,
    HostDescriptor, InboxItem, InboxMutation, IssueComment, IssuePriority, IssueRecord,
    PeerHandoffRecord, Presence, ProjectRecord, RunLogLine, RunState, SessionRecord,
    SomadClientFrame, SomadEvent, SomadRequest, SomadResponse, SomadServerFrame, SomadSnapshot,
    SomadSubscriptionTarget, SquadMode, SquadRecord, TaskRunRecord, TransitionPreview,
    TurnDeltaFrame, TurnRecord, WorkflowColumn, WorkflowDefinition, WorkspaceRecord,
};
use synapse::visibility::{
    ConnectionRole, ContactVisibility, DocumentScope, Origin, Principal, PrincipalSubject,
    WorkspaceDocVisibility,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

fn ts() -> Timestamp {
    Timestamp::parse("2026-12-29T12:00:00Z").expect("valid timestamp")
}

fn test_origin() -> Origin {
    Origin::new(
        "person:owen",
        Principal {
            subject: PrincipalSubject::Person {
                id: PersonId::new_v4(),
            },
            display_name: Some("Owen".to_owned()),
        },
        DaemonName::parse("soma-home").expect("valid daemon name"),
        vec![],
    )
}

fn unique_unix_path(_label: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("sc-{}-{n}.sock", std::process::id()))
}

#[derive(Clone)]
struct MockState {
    host_id: HostId,
    server_name: String,
    log_id: Arc<Mutex<LogId>>,
    high_water: Arc<Mutex<Option<Sequence>>>,
    pairing_code: Option<String>,
    tamper_server_proof: bool,
    cert_sha256: Option<[u8; 32]>,
    heartbeat_ms: u64,
    drop_first_connection: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    #[allow(clippy::option_option)]
    last_subscribe_after: Arc<Mutex<Option<Option<Sequence>>>>,
    got_pong: Arc<AtomicBool>,
    got_credits: Arc<Mutex<u32>>,
    workspace_id: WorkspaceId,
    project_id: ProjectId,
    issue_id: IssueId,
    bot_id: BotId,
    run_id: RunId,
    approval_id: ApprovalId,
    session_id: SessionId,
    thread_id: ThreadId,
    squad_id: SquadId,
    autopilot_id: AutopilotId,
    mount_id: MountId,
}

impl MockState {
    fn new(name: &str) -> Self {
        Self {
            host_id: HostId::new_v4(),
            server_name: name.to_owned(),
            log_id: Arc::new(Mutex::new(LogId::new_v4())),
            high_water: Arc::new(Mutex::new(Some(Sequence(2)))),
            pairing_code: None,
            tamper_server_proof: false,
            cert_sha256: None,
            heartbeat_ms: 15_000,
            drop_first_connection: Arc::new(AtomicBool::new(false)),
            connections: Arc::new(AtomicUsize::new(0)),
            last_subscribe_after: Arc::new(Mutex::new(None)),
            got_pong: Arc::new(AtomicBool::new(false)),
            got_credits: Arc::new(Mutex::new(0)),
            workspace_id: WorkspaceId::new_v4(),
            project_id: ProjectId::new_v4(),
            issue_id: IssueId::new_v4(),
            bot_id: BotId::new_v4(),
            run_id: RunId::new_v4(),
            approval_id: ApprovalId::new_v4(),
            session_id: SessionId::new_v4(),
            thread_id: ThreadId::new_v4(),
            squad_id: SquadId::new_v4(),
            autopilot_id: AutopilotId::new_v4(),
            mount_id: MountId::new_v4(),
        }
    }

    fn host_descriptor(&self) -> HostDescriptor {
        HostDescriptor {
            host_id: self.host_id,
            daemon_name: DaemonName::parse(&self.server_name).expect("valid daemon name"),
            presence: Presence::Online,
            capabilities: [Capability::SomadCore, Capability::CursorReplay]
                .into_iter()
                .collect(),
            last_heartbeat_at: Some(ts()),
        }
    }

    fn bot_descriptor(&self) -> BotDescriptor {
        BotDescriptor {
            bot_id: self.bot_id,
            slug: AgentSlug::parse("kit").expect("valid slug"),
            address: QualifiedAddress::parse(&format!("kit@{}", self.server_name))
                .expect("valid address"),
            display_name: "Kit".to_owned(),
            visibility: ContactVisibility::Public,
            presence: Presence::Online,
            host_id: self.host_id,
            capabilities: [Capability::SomadCore].into_iter().collect(),
        }
    }

    fn issue_record(&self, status: &str, rev: u64) -> IssueRecord {
        IssueRecord {
            issue_id: self.issue_id,
            key: IssueKey::parse("OOS-7").expect("valid key"),
            project_id: self.project_id,
            title: "Build soma-client".to_owned(),
            description: "SDK".to_owned(),
            status: status.to_owned(),
            priority: IssuePriority::Medium,
            parent_id: None,
            stage: None,
            blocked_by: vec![],
            properties: BTreeMap::default(),
            external_ref: None,
            human_assignees: vec![],
            bot_assignee: None,
            labels: vec![],
            sync_state: synapse::tracker::IssueSyncState::Native,
            source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
            revision: rev,
            updated_at: ts(),
        }
    }

    fn session_record(&self, latest: Sequence) -> SessionRecord {
        SessionRecord {
            session_id: self.session_id,
            thread_id: self.thread_id,
            title: "SDK session".to_owned(),
            peer_tainted: false,
            latest_sequence: latest,
            kind: synapse::somad::SessionKind::default(),
        }
    }
}

async fn read_one_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Option<SomadClientFrame> {
    let mut hdr = [0u8; 4];
    if reader.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let len = u32::from_be_bytes(hdr) as usize;
    assert!(len > 0 && len <= max_len, "invalid frame len {len}");
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.ok()?;
    serde_json::from_slice(&buf).ok()
}

async fn write_one_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &SomadServerFrame,
    max_len: usize,
) -> bool {
    let bytes = encode_frame(frame, max_len).expect("encode server frame");
    if writer.write_all(&bytes).await.is_err() {
        return false;
    }
    writer.flush().await.is_ok()
}

#[allow(clippy::too_many_lines)]
async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(stream: S, state: MockState) {
    let conn_num = state.connections.fetch_add(1, Ordering::SeqCst) + 1;
    let (mut reader, mut writer) = tokio::io::split(stream);

    let Some(SomadClientFrame::Hello(client_hello)) =
        read_one_frame(&mut reader, MAX_HELLO_BYTES).await
    else {
        return;
    };

    let mut paired = None;
    if let Some(ClientAuth::Pair { proof, .. }) = &client_hello.auth {
        let Some(code) = &state.pairing_code else {
            let _ = write_one_frame(
                &mut writer,
                &SomadServerFrame::Error(ErrorFrame {
                    id: None,
                    code: ErrorCode::InvalidPairingCode,
                    message: "pairing disabled".to_owned(),
                    retryable: false,
                }),
                MAX_HELLO_BYTES,
            )
            .await;
            return;
        };
        let cert_sha = state
            .cert_sha256
            .expect("tls cert sha required for pairing");
        let expected_client = client_pairing_proof(code, &cert_sha).expect("valid pairing code");
        if !verify_pairing_proof(&expected_client, proof) {
            let _ = write_one_frame(
                &mut writer,
                &SomadServerFrame::Error(ErrorFrame {
                    id: None,
                    code: ErrorCode::InvalidPairingCode,
                    message: "client proof mismatch".to_owned(),
                    retryable: false,
                }),
                MAX_HELLO_BYTES,
            )
            .await;
            return;
        }
        let mut srv_proof = server_pairing_proof(code, &cert_sha).expect("server proof");
        if state.tamper_server_proof {
            srv_proof = "0".repeat(64);
        }
        let fp_hex = cert_sha
            .iter()
            .fold(String::with_capacity(64), |mut acc, b| {
                let _ = write!(acc, "{b:02x}");
                acc
            });
        paired = Some(PairedDevice {
            device_id: "dev-1".to_owned(),
            bearer_token: "tok-paired-123".to_owned(),
            server_proof: srv_proof,
            tls_fingerprint: CertFingerprint::parse(&fp_hex).expect("valid fingerprint"),
        });
    }

    let offered: BTreeSet<Capability> = [
        Capability::SomadCore,
        Capability::Workflows,
        Capability::CursorReplay,
        Capability::TurnStreamingCredit,
        Capability::EngramDocGateway,
    ]
    .into_iter()
    .collect();

    let hello = ServerHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Somad,
        server: ServerIdentity {
            host_id: state.host_id,
            server_name: DaemonName::parse(&state.server_name).expect("valid daemon name"),
            instance_id: format!("inst-{conn_num}"),
        },
        log_id: *state.log_id.lock().await,
        high_water: *state.high_water.lock().await,
        role: ConnectionRole::Operator,
        visibility: VisibilityGrantSummary {
            principal_id: "person:owen".to_owned(),
            mounted_docs: true,
            allowed_minds: BTreeSet::new(),
        },
        capabilities: negotiate_capabilities(&client_hello.requested_capabilities, &offered),
        limits: FrameLimits {
            max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
            heartbeat_ms: state.heartbeat_ms,
        },
        paired,
    };

    if !write_one_frame(
        &mut writer,
        &SomadServerFrame::Hello(hello),
        MAX_HELLO_BYTES,
    )
    .await
    {
        return;
    }

    while let Some(frame) = read_one_frame(&mut reader, MAX_FRAME_BYTES).await {
        match frame {
            SomadClientFrame::Hello(_) => return,
            SomadClientFrame::Ping(ping) => {
                if !write_one_frame(
                    &mut writer,
                    &SomadServerFrame::Pong(PongFrame { nonce: ping.nonce }),
                    MAX_FRAME_BYTES,
                )
                .await
                {
                    return;
                }
            }
            SomadClientFrame::Pong(_) => {
                state.got_pong.store(true, Ordering::SeqCst);
            }
            SomadClientFrame::GrantCredits { credits, .. } => {
                *state.got_credits.lock().await += credits;
            }
            SomadClientFrame::Unsubscribe {
                id,
                subscription_id,
            } => {
                let _ = write_one_frame(
                    &mut writer,
                    &SomadServerFrame::Unsubscribed {
                        id,
                        ack: UnsubscribedAck { subscription_id },
                    },
                    MAX_FRAME_BYTES,
                )
                .await;
            }
            SomadClientFrame::Subscribe(sub) => {
                *state.last_subscribe_after.lock().await = Some(sub.after);
                let sub_id = SubscriptionId(conn_num as u64 * 100 + sub.id.0);
                let resumed = sub.after.is_some();

                match sub.target {
                    SomadSubscriptionTarget::Directory => {
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Subscribed {
                                id: sub.id,
                                ack: SubscribedAck {
                                    subscription_id: sub_id,
                                    resumed,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .await;
                        if resumed {
                            let mut bot = state.bot_descriptor();
                            bot.presence = Presence::Busy;
                            let _ = write_one_frame(
                                &mut writer,
                                &SomadServerFrame::Event(EventEnvelope {
                                    subscription_id: sub_id,
                                    previous: sub.after,
                                    sequence: Sequence(sub.after.unwrap().0 + 1),
                                    body: SomadEvent::BotUpdated { bot },
                                }),
                                MAX_FRAME_BYTES,
                            )
                            .await;
                        } else {
                            let _ = write_one_frame(
                                &mut writer,
                                &SomadServerFrame::Snapshot(SnapshotEnvelope {
                                    subscription_id: sub_id,
                                    at_sequence: Some(Sequence(2)),
                                    body: SomadSnapshot::Directory {
                                        hosts: vec![state.host_descriptor()],
                                        bots: vec![state.bot_descriptor()],
                                    },
                                }),
                                MAX_FRAME_BYTES,
                            )
                            .await;
                        }
                        if state.drop_first_connection.swap(false, Ordering::SeqCst) {
                            return;
                        }
                    }
                    SomadSubscriptionTarget::Thread { thread_id } => {
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Subscribed {
                                id: sub.id,
                                ack: SubscribedAck {
                                    subscription_id: sub_id,
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .await;
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Snapshot(SnapshotEnvelope {
                                subscription_id: sub_id,
                                at_sequence: Some(Sequence(1)),
                                body: SomadSnapshot::Thread {
                                    session: state.session_record(Sequence(1)),
                                    turns: vec![],
                                    roster: None,
                                    scope_summary: None,
                                    live_presence: vec![],
                                    turn_queue: vec![],
                                },
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .await;
                        let turn_id = TurnId::new_v4();
                        let item_id = ItemId::new_v4();
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::TurnDelta(TurnDeltaFrame {
                                subscription_id: sub_id,
                                thread_id,
                                turn_id,
                                item_id,
                                bot_id: None,
                                chunk_index: 0,
                                text_delta: "Hel".to_owned(),
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .await;
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::TurnDelta(TurnDeltaFrame {
                                subscription_id: sub_id,
                                thread_id,
                                turn_id,
                                item_id,
                                bot_id: None,
                                chunk_index: 1,
                                text_delta: "lo!".to_owned(),
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .await;
                        // Duplicate sequence 1 should be ignored cleanly.
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Event(EventEnvelope {
                                subscription_id: sub_id,
                                previous: Some(Sequence(0)),
                                sequence: Sequence(1),
                                body: SomadEvent::TurnCommitted {
                                    thread_id,
                                    turn_id,
                                    item_id,
                                    origin: test_origin(),
                                    text: "dup".to_owned(),
                                    roster_revision: None,
                                    conf_audience: std::collections::BTreeSet::default(),
                                    mentions: vec![],
                                    reply_to_turn_id: None,
                                    dispatch_override: None,
                                    sender_host_id: None,
                                    sender_device_id: None,
                                },
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .await;
                    }
                    SomadSubscriptionTarget::RunLog { run_id } => {
                        // Intentionally send snapshot BEFORE subscribed ack to prove tolerance.
                        let run = TaskRunRecord {
                            run_id,
                            issue_id: state.issue_id,
                            bot_id: state.bot_id,
                            host_id: state.host_id,
                            state: RunState::Running,
                            started_at: ts(),
                            finished_at: None,
                            latest_run_seq: 1,
                        };
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Snapshot(SnapshotEnvelope {
                                subscription_id: sub_id,
                                at_sequence: Some(Sequence(1)),
                                body: SomadSnapshot::RunLog {
                                    run,
                                    lines: vec![RunLogLine {
                                        run_id,
                                        run_seq: 1,
                                        stream: "stdout".to_owned(),
                                        text: "line 1".to_owned(),
                                        timestamp: ts(),
                                    }],
                                    evicted_through: 0,
                                },
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .await;
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Subscribed {
                                id: sub.id,
                                ack: SubscribedAck {
                                    subscription_id: sub_id,
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .await;
                        // Emit line 4, creating dense gap (2..=3).
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Event(EventEnvelope {
                                subscription_id: sub_id,
                                previous: Some(Sequence(1)),
                                sequence: Sequence(2),
                                body: SomadEvent::RunLogAppended {
                                    line: RunLogLine {
                                        run_id,
                                        run_seq: 4,
                                        stream: "stdout".to_owned(),
                                        text: "line 4".to_owned(),
                                        timestamp: ts(),
                                    },
                                },
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .await;
                    }
                    _ => {
                        let _ = write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Subscribed {
                                id: sub.id,
                                ack: SubscribedAck {
                                    subscription_id: sub_id,
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .await;
                    }
                }
            }
            SomadClientFrame::Request(req) => {
                let frame = handle_rpc(req.id, req.body, &state);
                if !write_one_frame(&mut writer, &frame, MAX_FRAME_BYTES).await {
                    return;
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn handle_rpc(id: RequestId, req: SomadRequest, state: &MockState) -> SomadServerFrame {
    let body = match req {
        SomadRequest::ListHosts => SomadResponse::Hosts {
            hosts: vec![state.host_descriptor()],
        },
        SomadRequest::ListBots => SomadResponse::Bots {
            bots: vec![state.bot_descriptor()],
        },
        SomadRequest::ResolveBot { .. } => SomadResponse::Bot {
            bot: state.bot_descriptor(),
        },
        SomadRequest::ListWorkspaces => SomadResponse::Workspaces {
            workspaces: vec![WorkspaceRecord {
                workspace_id: state.workspace_id,
                slug: "soma".to_owned(),
                display_name: "Soma".to_owned(),
                revision: 1,
            }],
        },
        SomadRequest::ListProjects { workspace_id } => SomadResponse::Projects {
            projects: vec![ProjectRecord {
                project_id: state.project_id,
                workspace_id,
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
            }],
        },
        SomadRequest::ResolveProjectChat { project_id } => SomadResponse::ProjectChat {
            project_id,
            binding: None,
            session: None,
        },
        SomadRequest::GetWorkflow { project_id } => SomadResponse::Workflow {
            workflow: WorkflowDefinition {
                project_id,
                name: "ostack".to_owned(),
                columns: vec![WorkflowColumn {
                    key: "in_progress".to_owned(),
                    label: "In Progress".to_owned(),
                    category: "in_progress".to_owned(),
                    position: 1,
                    handoff_bot: Some(state.bot_id),
                    starts_run_on_enter: true,
                    allowed_next: vec!["in_review".to_owned()],
                }],
                revision: 1,
            },
        },
        SomadRequest::PreviewTransition {
            issue_id,
            to_status,
        } => SomadResponse::TransitionPreview {
            preview: TransitionPreview {
                issue_id,
                from_status: "todo".to_owned(),
                to_status,
                starts_run: true,
                handoff_bot: Some(state.bot_id),
            },
        },
        SomadRequest::GetIssue { .. } => SomadResponse::Issue {
            issue: state.issue_record("in_progress", 2),
        },
        SomadRequest::CreateIssue { .. } => SomadResponse::Issue {
            issue: state.issue_record("todo", 1),
        },
        SomadRequest::TransitionIssue {
            base_revision,
            to_status,
            ..
        } => {
            if base_revision != 2 {
                return SomadServerFrame::Error(ErrorFrame {
                    id: Some(id),
                    code: ErrorCode::RevisionConflict,
                    message: "stale revision".to_owned(),
                    retryable: false,
                });
            }
            SomadResponse::Issue {
                issue: state.issue_record(&to_status, 3),
            }
        }
        SomadRequest::AddComment {
            issue_id,
            parent_comment_id,
            body,
            actions,
            ..
        } => SomadResponse::Comment {
            comment: IssueComment {
                comment_id: ItemId::new_v4(),
                issue_id,
                parent_comment_id,
                origin: test_origin(),
                body,
                actions,
                external_comment_id: None,
                visibility: synapse::tracker::CommentVisibility::Public,
                sync_state: synapse::tracker::IssueSyncState::Native,
                source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
                created_at: ts(),
            },
        },
        SomadRequest::StartRun {
            issue_id, bot_id, ..
        } => SomadResponse::Run {
            run: TaskRunRecord {
                run_id: state.run_id,
                issue_id,
                bot_id,
                host_id: state.host_id,
                state: RunState::Running,
                started_at: ts(),
                finished_at: None,
                latest_run_seq: 0,
            },
        },
        SomadRequest::CancelRun { run_id, .. } => SomadResponse::Run {
            run: TaskRunRecord {
                run_id,
                issue_id: state.issue_id,
                bot_id: state.bot_id,
                host_id: state.host_id,
                state: RunState::Cancelled,
                started_at: ts(),
                finished_at: Some(ts()),
                latest_run_seq: 1,
            },
        },
        SomadRequest::CreatePeerHandoff {
            direction,
            to,
            issue_id,
            ..
        } => SomadResponse::PeerHandoff {
            handoff: PeerHandoffRecord {
                handoff_id: ItemId::new_v4(),
                direction,
                from: state.bot_descriptor().address,
                to,
                issue_id,
                origin: test_origin(),
                status: HandoffStatus::PendingReview,
                review_challenge_id: Some("chal-1".to_owned()),
                receipt_hash: None,
                updated_at: ts(),
            },
        },
        SomadRequest::ReviewPeerHandoff {
            handoff_id, accept, ..
        } => SomadResponse::PeerHandoff {
            handoff: PeerHandoffRecord {
                handoff_id,
                direction: HandoffDirection::Lateral,
                from: state.bot_descriptor().address,
                to: state.bot_descriptor().address,
                issue_id: state.issue_id,
                origin: test_origin(),
                status: if accept {
                    HandoffStatus::Accepted
                } else {
                    HandoffStatus::Rejected
                },
                review_challenge_id: None,
                receipt_hash: None,
                updated_at: ts(),
            },
        },
        SomadRequest::ApplyInboxMutation { mutation, .. } => {
            let unread = matches!(mutation, InboxMutation::MarkUnread { .. });
            SomadResponse::InboxItem {
                item: InboxItem {
                    issue_id: state.issue_id,
                    issue_key: IssueKey::parse("OOS-7").expect("valid key"),
                    title: "Build soma-client".to_owned(),
                    unread,
                    archived: false,
                    subscribed: true,
                    snoozed_until: None,
                    latest_sequence: Sequence(2),
                },
            }
        }
        SomadRequest::GetApproval { approval_id } => SomadResponse::Approval {
            approval: ApprovalRecord {
                approval_id,
                requester: state.bot_descriptor().address,
                host_id: state.host_id,
                requested_action: "push".to_owned(),
                scope: "repo:soma".to_owned(),
                consequences: "pushes branch".to_owned(),
                state: ApprovalState::Pending,
                revision: 1,
                expires_at: ts(),
            },
        },
        SomadRequest::DecideApproval {
            approval_id,
            decision,
            ..
        } => SomadResponse::Approval {
            approval: ApprovalRecord {
                approval_id,
                requester: state.bot_descriptor().address,
                host_id: state.host_id,
                requested_action: "push".to_owned(),
                scope: "repo:soma".to_owned(),
                consequences: "pushes branch".to_owned(),
                state: match decision {
                    ApprovalDecision::Approve => ApprovalState::Approved,
                    ApprovalDecision::Deny => ApprovalState::Denied,
                },
                revision: 2,
                expires_at: ts(),
            },
        },
        SomadRequest::SendChatMessage { .. } => SomadResponse::ChatAccepted {
            turn_id: TurnId::new_v4(),
            sequence: Sequence(3),
        },
        SomadRequest::ListSessions { .. } => SomadResponse::Sessions {
            sessions: vec![state.session_record(Sequence(2))],
        },
        SomadRequest::GetThreadHistory { .. } => SomadResponse::ThreadHistory {
            session: state.session_record(Sequence(2)),
            turns: vec![TurnRecord {
                turn_id: TurnId::new_v4(),
                thread_id: state.thread_id,
                item_id: ItemId::new_v4(),
                origin: test_origin(),
                text: "hi".to_owned(),
                sequence: Sequence(1),
                created_at: ts(),
                roster_revision: None,
                conf_audience: std::collections::BTreeSet::default(),
                mentions: vec![],
                reply_to_turn_id: None,
                dispatch_override: None,
                sender_host_id: None,
                sender_device_id: None,
            }],
        },
        SomadRequest::ListSquads { workspace_id } => SomadResponse::Squads {
            squads: vec![SquadRecord {
                squad_id: state.squad_id,
                workspace_id,
                name: "Soma Core".to_owned(),
                mode: SquadMode::Leader,
                leader_bot_id: Some(state.bot_id),
                member_bot_ids: vec![state.bot_id],
            }],
        },
        SomadRequest::ListAutopilots { workspace_id } => SomadResponse::Autopilots {
            autopilots: vec![AutopilotRecord {
                autopilot_id: state.autopilot_id,
                workspace_id,
                name: "Daily sweep".to_owned(),
                trigger: "0 9 * * *".to_owned(),
                enabled: true,
                target_bot_id: state.bot_id,
            }],
        },
        SomadRequest::CreatePairingCode { .. } => SomadResponse::PairingCode {
            code: "ABCD-EFGH".to_owned(),
            expires_at: ts(),
        },
        SomadRequest::QueryActivity { .. } => SomadResponse::Activity {
            entries: vec![ActivityEntry {
                sequence: Sequence(1),
                origin: test_origin(),
                action: "issue.created".to_owned(),
                summary: "created OOS-7".to_owned(),
                timestamp: ts(),
            }],
        },
        SomadRequest::PruneActivity {
            through_sequence, ..
        } => SomadResponse::ActivityPruned { through_sequence },
        SomadRequest::GetBotHarnessConfig {
            bot_id,
            scope,
            profile_id,
        } => SomadResponse::BotHarnessConfig {
            config: synapse::somad::BotHarnessConfigView {
                bot_id,
                slug: AgentSlug::parse("alice").unwrap(),
                policy_generation: 1,
                scope,
                profile_id,
                profile: None,
                harness: Some("claude_code".to_owned()),
                effective_kind: synapse::somad::HarnessKindWire::ClaudeCode,
                effective_model: None,
                bot_override: None,
                effective_provider: synapse::somad::ProviderOverrideSummary::default(),
            },
        },
        SomadRequest::SetBotHarnessConfig {
            bot_id,
            scope,
            profile_id,
            profile,
            harness,
            provider,
            ..
        } => {
            let summary = provider.map(|ov| synapse::somad::ProviderOverrideSummary {
                command: ov.command,
                args: ov.args,
                env_keys: ov.env.into_keys().collect(),
                model: ov.model,
            });
            SomadResponse::BotHarnessConfig {
                config: synapse::somad::BotHarnessConfigView {
                    bot_id,
                    slug: AgentSlug::parse("alice").unwrap(),
                    policy_generation: 2,
                    scope,
                    profile_id,
                    profile,
                    harness,
                    effective_kind: synapse::somad::HarnessKindWire::ClaudeCode,
                    effective_model: summary.as_ref().and_then(|s| s.model.clone()),
                    bot_override: summary.clone(),
                    effective_provider: summary.unwrap_or_default(),
                },
            }
        }
        SomadRequest::EngramDocGateway(EngramDocGatewayRequest::ListMounts) => {
            SomadResponse::GatewayMounts {
                mount_ids: vec![state.mount_id],
                evaluated_epochs: std::collections::BTreeMap::new(),
            }
        }
        SomadRequest::EngramTerminologyGateway(_) => SomadResponse::GatewayTerminologyList {
            items: Vec::new(),
            conflicts: Vec::new(),
            next_cursor: None,
        },
        SomadRequest::EngramDocGateway(
            EngramDocGatewayRequest::ListDocs { .. }
            | EngramDocGatewayRequest::SearchDocs { .. }
            | EngramDocGatewayRequest::GetDoc { .. },
        ) => SomadResponse::GatewayDocs {
            docs: vec![GatewayDocSummary {
                doc_id: synapse::ids::DocId::new_v4(),
                scope: DocumentScope::Workspace {
                    workspace_id: state.workspace_id,
                    folder_id: None,
                    visibility: WorkspaceDocVisibility::Workspace,
                },
                title: "Spec".to_owned(),
                revision: 1,
                updated_at: ts(),
                host_id: None,
                vault_id: None,
                read_only: None,
                effective_perms: None,
            }],
            evaluated_epochs: std::collections::BTreeMap::new(),
        },
        _ => {
            return SomadServerFrame::Error(ErrorFrame::request(
                id,
                ErrorCode::UnsupportedCapability,
                "not implemented in integration mock",
                false,
            ));
        }
    };
    SomadServerFrame::Response(ResponseEnvelope { id, body })
}

fn spawn_unix_server(state: MockState) -> PathBuf {
    let path = unique_unix_path(&state.server_name);
    let listener = UnixListener::bind(&path).expect("bind unix socket");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = state.clone();
            tokio::spawn(serve_connection(stream, st));
        }
    });
    path
}

async fn spawn_tls_server(mut state: MockState) -> (std::net::SocketAddr, [u8; 32], Vec<u8>) {
    let certified =
        generate_simple_self_signed(vec!["localhost".to_owned()]).expect("generate self-signed");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let cert_pem = certified.cert.pem().into_bytes();
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let cert_sha = sha256_bytes(cert_der.as_ref());
    state.cert_sha256 = Some(cert_sha);

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let st = state.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(tcp).await {
                    serve_connection(tls, st).await;
                }
            });
        }
    });

    (addr, cert_sha, cert_pem)
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn unix_full_rpc_surface_and_error_isolation() {
    let state = MockState::new("soma-home");
    let sock = spawn_unix_server(state.clone());

    let conn = HostConnection::connect(HostEndpoint::new(
        "home",
        TransportConfig::Unix { path: sock.clone() },
    ))
    .await
    .expect("connect unix");

    assert_eq!(conn.host_id(), Some(state.host_id));
    let hello = conn.server_hello().expect("server hello");
    assert!(hello.capabilities.contains(&Capability::SomadCore));
    assert!(hello.capabilities.contains(&Capability::CursorReplay));

    assert_eq!(conn.list_hosts().await.unwrap().len(), 1);
    assert_eq!(conn.list_bots().await.unwrap()[0].display_name, "Kit");
    assert_eq!(conn.resolve_bot("kit").await.unwrap().bot_id, state.bot_id);
    assert_eq!(conn.list_workspaces().await.unwrap().len(), 1);
    assert_eq!(
        conn.list_projects(state.workspace_id).await.unwrap().len(),
        1
    );
    assert_eq!(
        conn.get_workflow(state.project_id).await.unwrap().name,
        "ostack"
    );
    assert!(
        conn.preview_transition(state.issue_id, "in_progress")
            .await
            .unwrap()
            .starts_run
    );
    assert_eq!(conn.get_issue(state.issue_id).await.unwrap().revision, 2);
    assert_eq!(
        conn.create_issue(
            new_command_id(),
            state.project_id,
            "Title",
            "Desc",
            IssuePriority::Medium,
            None,
            None,
        )
        .await
        .unwrap()
        .status,
        "todo"
    );

    // Request-scoped RevisionConflict must NOT tear down the connection.
    let err = conn
        .transition_issue(new_command_id(), state.issue_id, 99, "done")
        .await
        .expect_err("stale revision must fail");
    match err {
        ClientError::Server(frame) => assert_eq!(frame.code, ErrorCode::RevisionConflict),
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(
        conn.transition_issue(new_command_id(), state.issue_id, 2, "in_review")
            .await
            .unwrap()
            .status,
        "in_review"
    );

    assert_eq!(
        conn.add_comment(new_command_id(), state.issue_id, None, "hello", vec![])
            .await
            .unwrap()
            .body,
        "hello"
    );
    let run = conn
        .start_run(new_command_id(), state.issue_id, state.bot_id)
        .await
        .unwrap();
    assert_eq!(run.state, RunState::Running);
    assert_eq!(
        conn.cancel_run(new_command_id(), run.run_id)
            .await
            .unwrap()
            .state,
        RunState::Cancelled
    );

    let handoff = conn
        .create_peer_handoff(
            new_command_id(),
            HandoffDirection::Lateral,
            state.bot_descriptor().address,
            state.issue_id,
        )
        .await
        .unwrap();
    assert_eq!(
        conn.review_peer_handoff(new_command_id(), handoff.handoff_id, "chal-1", true)
            .await
            .unwrap()
            .status,
        HandoffStatus::Accepted
    );

    let inbox_item = conn
        .apply_inbox_mutation(
            new_command_id(),
            InboxMutation::MarkRead {
                issue_id: state.issue_id,
                through_sequence: Sequence(2),
            },
        )
        .await
        .unwrap();
    assert!(!inbox_item.unread);

    assert_eq!(
        conn.get_approval(state.approval_id).await.unwrap().state,
        ApprovalState::Pending
    );
    assert_eq!(
        conn.decide_approval(
            new_command_id(),
            state.approval_id,
            1,
            ApprovalDecision::Approve,
        )
        .await
        .unwrap()
        .state,
        ApprovalState::Approved
    );

    assert_eq!(
        conn.send_chat_message(new_command_id(), state.thread_id, "hi")
            .await
            .unwrap()
            .1,
        Sequence(3)
    );
    assert_eq!(conn.list_sessions(None, 10).await.unwrap().len(), 1);
    assert_eq!(
        conn.get_thread_history(state.thread_id, None, 10)
            .await
            .unwrap()
            .1
            .len(),
        1
    );
    assert_eq!(conn.list_squads(state.workspace_id).await.unwrap().len(), 1);
    assert_eq!(
        conn.list_autopilots(state.workspace_id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        conn.create_pairing_code(new_command_id(), "phone")
            .await
            .unwrap()
            .0,
        "ABCD-EFGH"
    );
    assert_eq!(conn.query_activity(None, 10, false).await.unwrap().len(), 1);
    assert_eq!(
        conn.prune_activity(new_command_id(), Sequence(1))
            .await
            .unwrap(),
        Sequence(1)
    );
    assert_eq!(conn.gateway_list_mounts().await.unwrap().len(), 1);
    assert_eq!(
        conn.gateway_list_docs(Some(state.workspace_id), None, None, None)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        conn.gateway_search_docs("spec", Some(state.workspace_id), 5)
            .await
            .unwrap()
            .len(),
        1
    );

    conn.close();
    let _ = std::fs::remove_file(sock);
}

#[tokio::test]
async fn tls_pinning_ca_and_mutual_hmac_pairing() {
    let mut state = MockState::new("soma-tls");
    state.pairing_code = Some("ABCD-2345".to_owned());
    let (addr, cert_sha, cert_pem) = spawn_tls_server(state.clone()).await;

    // 1. Fail-closed TLS config without pin, CA, or pairing mode must fail.
    let insecure_ep = HostEndpoint::new(
        "insecure",
        TransportConfig::Tcp {
            addr: addr.to_string(),
            tls: Some(TlsClientConfig {
                server_name: "localhost".to_owned(),
                pinned_cert_sha256: None,
                ca_pem: None,
                pairing_mode: false,
            }),
        },
    );
    assert!(HostConnection::connect(insecure_ep).await.is_err());

    // 2. Wrong SHA-256 pin must fail.
    let bad_pin = [0xAA; 32];
    let bad_ep = HostEndpoint::new(
        "bad-pin",
        TransportConfig::Tcp {
            addr: addr.to_string(),
            tls: Some(TlsClientConfig::pinned("localhost", bad_pin)),
        },
    );
    assert!(matches!(
        HostConnection::connect(bad_ep).await,
        Err(ClientError::Tls(_))
    ));

    // 3. Matching SHA-256 pin succeeds.
    let pinned_ep = HostEndpoint::new(
        "pinned",
        TransportConfig::Tcp {
            addr: addr.to_string(),
            tls: Some(TlsClientConfig::pinned("localhost", cert_sha)),
        },
    )
    .with_auth(ClientAuthConfig::Bearer("tok".to_owned()));
    let conn = HostConnection::connect(pinned_ep)
        .await
        .expect("pinned TLS connect");
    assert_eq!(conn.host_id(), Some(state.host_id));
    assert!(conn.peer_tls_fingerprint().is_some());
    conn.close();

    // 4. CA PEM verification succeeds.
    let ca_ep = HostEndpoint::new(
        "ca",
        TransportConfig::Tcp {
            addr: addr.to_string(),
            tls: Some(TlsClientConfig::with_ca_pem("localhost", cert_pem)),
        },
    );
    let ca_conn = HostConnection::connect(ca_ep)
        .await
        .expect("CA TLS connect");
    assert_eq!(ca_conn.host_id(), Some(state.host_id));
    ca_conn.close();

    // 5. Mutual HMAC pairing succeeds with Crockford normalization (lowercase + hyphens).
    let pair_ep = HostEndpoint::new(
        "pair",
        TransportConfig::Tcp {
            addr: addr.to_string(),
            tls: Some(TlsClientConfig::pairing("localhost")),
        },
    )
    .with_auth(ClientAuthConfig::Pair {
        code: "ab cd-2345".to_owned(),
        device_name: "macbook".to_owned(),
    });
    let paired_conn = HostConnection::connect(pair_ep)
        .await
        .expect("pairing handshake");
    let paired = paired_conn
        .server_hello()
        .unwrap()
        .paired
        .expect("paired device");
    assert_eq!(paired.bearer_token, "tok-paired-123");
    paired_conn.close();

    // 6. Tampered server proof is rejected!
    let mut bad_state = MockState::new("soma-tamper");
    bad_state.pairing_code = Some("ABCD-2345".to_owned());
    bad_state.tamper_server_proof = true;
    let (bad_addr, _, _) = spawn_tls_server(bad_state).await;
    let tamper_ep = HostEndpoint::new(
        "tamper",
        TransportConfig::Tcp {
            addr: bad_addr.to_string(),
            tls: Some(TlsClientConfig::pairing("localhost")),
        },
    )
    .with_auth(ClientAuthConfig::Pair {
        code: "ABCD-2345".to_owned(),
        device_name: "macbook".to_owned(),
    });
    assert!(matches!(
        HostConnection::connect(tamper_ep).await,
        Err(ClientError::InvalidPairingProof)
    ));
}

#[tokio::test]
async fn live_projections_turn_deltas_credits_and_dense_gaps() {
    let state = MockState::new("soma-proj");
    let sock = spawn_unix_server(state.clone());

    let conn = HostConnection::connect(HostEndpoint::new(
        "proj",
        TransportConfig::Unix { path: sock.clone() },
    ))
    .await
    .unwrap();

    // Thread subscription: streaming TurnDelta accumulation + grant_credits + dup suppression.
    let thread_sub = conn
        .subscribe(
            SomadSubscriptionTarget::Thread {
                thread_id: state.thread_id,
            },
            None,
            4,
        )
        .await
        .unwrap();
    thread_sub.grant_credits(8).unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(*state.got_credits.lock().await, 8);
    match thread_sub.state() {
        ProjectionState::Thread(proj) => {
            assert_eq!(proj.streaming_buffers.len(), 1);
            let text = proj.streaming_buffers.values().next().unwrap();
            assert_eq!(text, "Hello!");
            // Duplicate turn at seq 1 was suppressed.
            assert_eq!(proj.turns.len(), 0);
        }
        other => panic!("expected Thread projection, got {other:?}"),
    }

    // RunLog subscription: snapshot before subscribed ack + dense run_seq gap detection.
    let run_sub = conn
        .subscribe(
            SomadSubscriptionTarget::RunLog {
                run_id: state.run_id,
            },
            None,
            0,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    match run_sub.state() {
        ProjectionState::RunLog(proj) => {
            assert!(proj.lines.contains_key(&1));
            assert!(proj.lines.contains_key(&4));
            assert_eq!(proj.missing_ranges(), &[(2, 3)]);
            assert_eq!(proj.unavailable_count(), 2);
        }
        other => panic!("expected RunLog projection, got {other:?}"),
    }

    thread_sub.unsubscribe().await.unwrap();
    run_sub.unsubscribe().await.unwrap();
    conn.close();
    let _ = std::fs::remove_file(sock);
}

#[tokio::test]
async fn reconnect_cursor_resume_and_log_rotation_reset() {
    // 1. Same log_id -> resumes with after: Some(2) and updates bot presence to Busy.
    let state = MockState::new("soma-resume");
    let sock = spawn_unix_server(state.clone());

    let ep = HostEndpoint::new("resume", TransportConfig::Unix { path: sock.clone() })
        .with_reconnect(ReconnectPolicy {
            initial_backoff: Duration::from_millis(30),
            max_backoff: Duration::from_millis(100),
            max_attempts: Some(5),
            heartbeat_timeout_factor: 3,
        });
    let conn = HostConnection::connect(ep).await.unwrap();
    let sub = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 0)
        .await
        .unwrap();
    // Trigger server-side drop after `sub` is established and claimed.
    state.drop_first_connection.store(true, Ordering::SeqCst);
    let _ = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 0)
        .await;

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(state.connections.load(Ordering::SeqCst) >= 2);
    assert_eq!(
        *state.last_subscribe_after.lock().await,
        Some(Some(Sequence(2)))
    );
    match sub.state() {
        ProjectionState::Directory(proj) => {
            assert_eq!(
                proj.bots.get(&state.bot_id).unwrap().presence,
                Presence::Busy
            );
        }
        other => panic!("expected Directory projection, got {other:?}"),
    }
    conn.close();
    let _ = std::fs::remove_file(sock);

    // 2. Rotated log_id -> emits StateReset and resubscribes with after: None.
    let rot_state = MockState::new("soma-rotate");
    let rot_sock = spawn_unix_server(rot_state.clone());
    let rot_ep = HostEndpoint::new(
        "rot",
        TransportConfig::Unix {
            path: rot_sock.clone(),
        },
    )
    .with_reconnect(ReconnectPolicy {
        initial_backoff: Duration::from_millis(30),
        max_backoff: Duration::from_millis(100),
        max_attempts: Some(5),
        heartbeat_timeout_factor: 3,
    });
    let rot_conn = HostConnection::connect(rot_ep).await.unwrap();
    let mut events = rot_conn.subscribe_events();
    let _sub = rot_conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 0)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Simulate log rotation before next reconnect.
    *rot_state.log_id.lock().await = LogId::new_v4();
    // Force disconnect by sending a reconnect trigger through a second subscribe after dropping.
    rot_state
        .drop_first_connection
        .store(true, Ordering::SeqCst);
    let _ = rot_conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 0)
        .await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut saw_reset = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(ConnectionEvent::StateReset { .. })) =
            tokio::time::timeout(Duration::from_millis(100), events.recv()).await
        {
            saw_reset = true;
            break;
        }
    }
    assert!(saw_reset, "expected StateReset on log_id rotation");
    assert_eq!(*rot_state.last_subscribe_after.lock().await, Some(None));
    rot_conn.close();
    let _ = std::fs::remove_file(rot_sock);
}

#[tokio::test]
async fn multi_host_manager_aggregates_hosts_and_bots() {
    let s1 = MockState::new("host-alpha");
    let s2 = MockState::new("host-beta");
    let sock1 = spawn_unix_server(s1.clone());
    let sock2 = spawn_unix_server(s2.clone());

    let client = SomaClient::new();
    client
        .connect_host(HostEndpoint::new(
            "alpha",
            TransportConfig::Unix {
                path: sock1.clone(),
            },
        ))
        .await
        .unwrap();
    client
        .connect_host(HostEndpoint::new(
            "beta",
            TransportConfig::Unix {
                path: sock2.clone(),
            },
        ))
        .await
        .unwrap();

    assert_eq!(client.connections().len(), 2);
    assert!(client.connection(s1.host_id).is_ok());
    assert!(client.connection_by_key("beta").is_ok());
    assert!(matches!(
        client.connection_by_key("missing"),
        Err(ClientError::UnknownEndpoint(_))
    ));

    let hosts = client.all_hosts().await;
    assert_eq!(hosts.len(), 2);
    assert!(hosts.iter().all(|(_, r)| r.is_ok()));

    let bots = client.all_bots().await;
    assert_eq!(bots.len(), 2);
    assert!(bots.iter().all(|(_, r)| r.is_ok()));

    client.remove_host("alpha");
    assert_eq!(client.connections().len(), 1);
    client.shutdown();
    assert_eq!(client.connections().len(), 0);

    let _ = std::fs::remove_file(sock1);
    let _ = std::fs::remove_file(sock2);
}

#[tokio::test]
async fn initial_cursor_without_baseline_resyncs_to_snapshot() {
    let state = MockState::new("reg-cursor");
    let sock = spawn_unix_server(state);
    let conn = HostConnection::connect(HostEndpoint::new(
        "cursor",
        TransportConfig::Unix { path: sock.clone() },
    ))
    .await
    .unwrap();
    let sub = conn
        .subscribe(SomadSubscriptionTarget::Directory, Some(Sequence(2)), 0)
        .await
        .unwrap();
    let _ = conn.list_hosts().await.unwrap();
    assert!(matches!(sub.state(), ProjectionState::Directory(_)));
    conn.close();
    let _ = std::fs::remove_file(sock);
}

#[tokio::test]
async fn late_state_watcher_sees_closed() {
    let state = MockState::new("reg-watch");
    let sock = spawn_unix_server(state);
    let conn = HostConnection::connect(HostEndpoint::new(
        "watch",
        TransportConfig::Unix { path: sock.clone() },
    ))
    .await
    .unwrap();
    conn.close();
    tokio::task::yield_now().await;
    let current = conn.watch_state().borrow().clone();
    assert!(matches!(current, soma_client::ConnectionState::Closed));
    let _ = std::fs::remove_file(sock);
}

#[tokio::test]
async fn reconnect_drains_resubscriptions_beyond_outbox_capacity() {
    let state = MockState::new("reg-cap");
    let sock = spawn_unix_server(state.clone());
    let mut ep = HostEndpoint::new("cap", TransportConfig::Unix { path: sock.clone() });
    ep.reconnect.initial_backoff = Duration::from_millis(15);
    ep.outbox_capacity = 16;
    let conn = HostConnection::connect(ep).await.unwrap();

    let mut handles = Vec::new();
    for _ in 0..17 {
        handles.push(
            conn.subscribe(SomadSubscriptionTarget::Directory, None, 0)
                .await
                .unwrap(),
        );
    }
    let mut events = conn.subscribe_events();
    state.drop_first_connection.store(true, Ordering::SeqCst);
    let _ = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 0)
        .await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(ConnectionEvent::Connected(_))) =
            tokio::time::timeout(Duration::from_millis(50), events.recv()).await
        {
            break;
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = conn.list_hosts().await.unwrap();
    let advanced = handles
        .iter()
        .filter(|h| h.last_applied() == Some(Sequence(3)))
        .count();
    assert_eq!(advanced, handles.len());
    conn.close();
    let _ = std::fs::remove_file(sock);
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn unsubscribe_during_delayed_resync_retires_pending_catalog() {
    use tokio::sync::Notify;

    let path = unique_unix_path("catalog-resync-race");
    let listener = UnixListener::bind(&path).expect("bind unix socket");
    let start = Arc::new(Notify::new());
    let pending = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let live: Arc<Mutex<std::collections::BTreeMap<u64, u128>>> =
        Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let requests = Arc::new(AtomicUsize::new(0));
    let state = MockState::new("catalog-race");

    let start_s = Arc::clone(&start);
    let pending_s = Arc::clone(&pending);
    let release_s = Arc::clone(&release);
    let live_s = Arc::clone(&live);
    let requests_s = Arc::clone(&requests);

    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let (mut reader, mut writer) = tokio::io::split(stream);

        let Some(SomadClientFrame::Hello(client_hello)) =
            read_one_frame(&mut reader, MAX_HELLO_BYTES).await
        else {
            return;
        };
        let offered: BTreeSet<Capability> = [
            Capability::SomadCore,
            Capability::FederatedCatalog,
            Capability::PolicyEpochFence,
        ]
        .into_iter()
        .collect();
        let hello = ServerHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Somad,
            server: ServerIdentity {
                host_id: state.host_id,
                server_name: DaemonName::parse(&state.server_name).expect("valid daemon name"),
                instance_id: "inst-1".to_owned(),
            },
            log_id: *state.log_id.lock().await,
            high_water: *state.high_water.lock().await,
            role: ConnectionRole::Operator,
            visibility: VisibilityGrantSummary {
                principal_id: "person:owen".to_owned(),
                mounted_docs: true,
                allowed_minds: BTreeSet::new(),
            },
            capabilities: negotiate_capabilities(&client_hello.requested_capabilities, &offered),
            limits: FrameLimits {
                max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
                heartbeat_ms: state.heartbeat_ms,
            },
            paired: None,
        };
        let _ = write_one_frame(
            &mut writer,
            &SomadServerFrame::Hello(hello),
            MAX_HELLO_BYTES,
        )
        .await;

        while let Some(frame) = read_one_frame(&mut reader, MAX_FRAME_BYTES).await {
            match frame {
                SomadClientFrame::Unsubscribe {
                    id,
                    subscription_id,
                } => {
                    assert!(
                        live_s.lock().await.remove(&subscription_id.0).is_some(),
                        "unexpected unsubscribe for {subscription_id:?}"
                    );
                    assert!(
                        write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Unsubscribed {
                                id,
                                ack: UnsubscribedAck { subscription_id },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .await
                    );
                }
                SomadClientFrame::Subscribe(sub) => {
                    let SomadSubscriptionTarget::Catalog { profile_id, .. } = sub.target else {
                        panic!("expected catalog target");
                    };
                    let n = requests_s.fetch_add(1, Ordering::SeqCst) + 1;
                    let subscription_id = SubscriptionId(n as u64);
                    if n == 2 {
                        pending_s.notify_one();
                        release_s.notified().await;
                    }
                    live_s
                        .lock()
                        .await
                        .insert(subscription_id.0, profile_id.unwrap().as_u128());
                    assert!(
                        write_one_frame(
                            &mut writer,
                            &SomadServerFrame::Subscribed {
                                id: sub.id,
                                ack: SubscribedAck {
                                    subscription_id,
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .await
                    );
                    if n == 1 {
                        start_s.notify_one();
                        assert!(
                            write_one_frame(
                                &mut writer,
                                &SomadServerFrame::Resync(synapse::envelopes::ResyncFrame {
                                    subscription_id,
                                    reason: synapse::replay::ResyncReason::VisibilityRevoked,
                                    high_water: Some(Sequence(2)),
                                }),
                                MAX_FRAME_BYTES,
                            )
                            .await
                        );
                    }
                }
                _ => {}
            }
        }
    });

    let conn = HostConnection::connect(HostEndpoint::new(
        "catalog-race",
        TransportConfig::Unix { path: path.clone() },
    ))
    .await
    .unwrap();
    let mut events = conn.subscribe_events();
    let mut catalog_sub = Some(
        conn.subscribe_catalog(Some(uuid::Uuid::from_u128(1)), BTreeMap::new())
            .await
            .unwrap(),
    );
    start.notify_one();
    while !matches!(events.recv().await.unwrap(), ConnectionEvent::Resync { .. }) {}
    pending.notified().await;
    assert!(
        catalog_sub
            .as_ref()
            .unwrap()
            .current_subscription_id()
            .is_none()
    );

    let release_task = Arc::clone(&release);
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        release_task.notify_one();
    });

    for p in [1u128, 2] {
        if let Some(old) = catalog_sub.take() {
            let _ = old.unsubscribe().await;
        }
        catalog_sub = Some(
            conn.subscribe_catalog(Some(uuid::Uuid::from_u128(p)), BTreeMap::new())
                .await
                .unwrap(),
        );
        let active: Vec<u128> = live.lock().await.values().copied().collect();
        assert_eq!(
            active,
            vec![p],
            "expected single live catalog for profile {p}"
        );
    }

    catalog_sub.take().unwrap().unsubscribe().await.unwrap();
    assert!(live.lock().await.is_empty(), "expected zero live catalogs");
    conn.close();
    let _ = std::fs::remove_file(path);
}
