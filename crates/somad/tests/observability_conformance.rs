//! End-to-end `OBS-01`–`OBS-04` conformance tests for `ADR-0014` (`SOMA-SPEC-OBSERVABILITY`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use somad::config::{
    OtlpExportConfig, OtlpPayloadModeConfig, OtlpProtocolConfig, ProfileDefaultsConfig, SomadConfig,
};
use somad::observability::otlp::{export_trace_otlp, is_export_allowed_for_profile};
use somad::observability::{
    DEFAULT_MAX_TRACE_BYTES, DEFAULT_RETENTION_SECS, StepUsageMetrics, TraceJournalManager,
    TraceProvenance,
};
use somad::server::{ConnectionContext, SomadNode, somad_offered_capabilities};
use somad::store::StoredEvent;
use synapse::error::ErrorCode;
use synapse::framing::{FrameDecoder, MAX_FRAME_BYTES, encode_frame};
use synapse::handshake::{Capability, ClientHello, ClientInfo, ServiceKind, WIRE_MAJOR};
use synapse::ids::{BotId, CommandId, HostId, ItemId, RequestId, RunId, ThreadId, Timestamp};
use synapse::somad::{
    CostStatusWire, IntakePolicyWire, RoutingReceipt, RoutingReceiptStatus,
    RoutingReceiptTraceResolution, SomadClientFrame, SomadRequest, SomadResponse, SomadServerFrame,
    SomadSnapshot, SomadSubscribeRequest, SomadSubscriptionTarget, TraceContentType, TraceCoverage,
    TracePayloadField, TraceRunStatus, TraceSearchField, TraceStepKind, TraceStepStatus,
};
use synapse::visibility::{ConnectionRole, TransportTrust};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use uuid::Uuid;

struct TempNode {
    dir: PathBuf,
    sock_path: PathBuf,
    node: Arc<SomadNode>,
    owner_id: Uuid,
    server_task: tokio::task::JoinHandle<()>,
}

impl TempNode {
    fn start() -> Self {
        // Keep Unix socket path short under macOS SUN_LEN (104 bytes) even without TMPDIR=/tmp.
        let short = &Uuid::new_v4().to_string()[..12];
        let dir = PathBuf::from("/tmp").join(format!("s-obs-{short}"));
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("s.sock");
        let host_id = Uuid::new_v4();
        let owner_id = Uuid::new_v4();
        let toml_str = format!(
            r#"
schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "obs-test"
key_file = "{}"
listen_unix = "{}"
default_device_role = "observer"
"#,
            dir.join("key").display(),
            sock_path.display()
        );
        let cfg: SomadConfig = toml::from_str(&toml_str).unwrap();
        let node =
            SomadNode::open(cfg, &dir, dir.join("state"), None, Duration::from_secs(5)).unwrap();
        let listener = UnixListener::bind(&sock_path).unwrap();
        let node_srv = Arc::clone(&node);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let n = Arc::clone(&node_srv);
                tokio::spawn(async move {
                    Box::pin(n.serve_unix_stream(stream)).await;
                });
            }
        });
        Self {
            dir,
            sock_path,
            node,
            owner_id,
            server_task: task,
        }
    }

    fn owner_ctx(&self) -> ConnectionContext {
        ConnectionContext {
            trust: TransportTrust::LocalUnixOwner,
            role: ConnectionRole::Operator,
            principal_id: format!("human:{}", self.owner_id),
            principal_uuid: self.owner_id,
            scoped_bot: None,
            delegators: Vec::new(),
            capabilities: somad_offered_capabilities(),
        }
    }

    async fn connect_wire(&self, caps: BTreeSet<Capability>) -> (UnixStream, FrameDecoder) {
        let mut stream = UnixStream::connect(&self.sock_path).await.unwrap();
        let hello = SomadClientFrame::Hello(ClientHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Somad,
            client: ClientInfo {
                name: "obs-test".to_owned(),
                version: "0.1.0".to_owned(),
            },
            requested_capabilities: caps,
            auth: None,
        });
        let raw = encode_frame(&hello, MAX_FRAME_BYTES).unwrap();
        stream.write_all(&raw).await.unwrap();
        let mut decoder = FrameDecoder::new(MAX_FRAME_BYTES);
        let frame = recv_frame(&mut stream, &mut decoder).await;
        assert!(matches!(frame, SomadServerFrame::Hello(_)));
        (stream, decoder)
    }
}

async fn send_frame(stream: &mut UnixStream, frame: &SomadClientFrame) {
    let raw = encode_frame(frame, MAX_FRAME_BYTES).unwrap();
    stream.write_all(&raw).await.unwrap();
}

async fn recv_frame(stream: &mut UnixStream, decoder: &mut FrameDecoder) -> SomadServerFrame {
    let mut buf = [0u8; 8192];
    loop {
        if let Some(frame) = decoder.try_next::<SomadServerFrame>().unwrap() {
            return frame;
        }
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0, "unexpected EOF waiting for Synapse frame");
        decoder.push(&buf[..n]).unwrap();
    }
}

impl Drop for TempNode {
    fn drop(&mut self) {
        self.server_task.abort();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn obs_01_dedup_crash_recovery_capability_gate() {
    let tn = TempNode::start();
    let host_id = HostId::from_uuid(tn.node.config.host.id);
    let run_id = RunId::from_uuid(Uuid::new_v4());
    let step_id = Uuid::new_v4();

    tn.node
        .trace_journal
        .start_run(run_id, TraceProvenance::default(), vec![])
        .await;
    tn.node
        .trace_journal
        .record_step_start(
            run_id,
            step_id,
            Some("evt-1".to_owned()),
            None,
            TraceStepKind::Tool,
            "exec_command",
            TraceContentType::TextPlain,
            TraceContentType::TextPlain,
            BTreeMap::new(),
        )
        .await;
    let first = tn
        .node
        .trace_journal
        .record_step_chunk(
            run_id,
            step_id,
            Some("chunk-dup".to_owned()),
            TracePayloadField::Result,
            TraceContentType::TextPlain,
            "hello world",
        )
        .await;
    assert!(first.is_some());
    // Duplicate source_event_id chunk must be dropped before run_seq assignment.
    let dup = tn
        .node
        .trace_journal
        .record_step_chunk(
            run_id,
            step_id,
            Some("chunk-dup".to_owned()),
            TracePayloadField::Result,
            TraceContentType::TextPlain,
            "hello world",
        )
        .await;
    assert!(dup.is_none());

    // Simulate a truncated mid-line EOF write and recover in a fresh manager.
    let wal_path = tn
        .node
        .trace_journal
        .runs_dir()
        .join(format!("{}.jsonl", run_id.as_uuid()));
    let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
    f.write_all(br#"{"op":"chunk","schema_version":1,"trunc"#)
        .unwrap();
    f.sync_all().unwrap();
    drop(f);

    let recovered_mgr = TraceJournalManager::open(
        Path::new(&tn.dir.join("state")),
        DEFAULT_RETENTION_SECS,
        DEFAULT_MAX_TRACE_BYTES,
        [9u8; 32],
    )
    .unwrap();
    let recovered = recovered_mgr.get_state(run_id).await.unwrap();
    assert_eq!(recovered.span_count(), 1);
    // run_seq 1 = Start, 2 = Chunk (duplicate dropped), 3 = crash-recovered Finish(Interrupted).
    assert_eq!(recovered.through_run_seq, 3);
    // Verify recovery persisted the sealed record to WAL (no in-memory-only synthesis).
    let recovered_wal = fs::read_to_string(&wal_path).unwrap();
    assert!(recovered_wal.contains("\"interrupted\""));
    let span = recovered.spans_in_order()[0].clone();
    assert_eq!(span.status, TraceStepStatus::Interrupted);
    assert_eq!(span.duration_ms, None);
    assert_eq!(span.end_time_unix_nano, None);
    assert_eq!(recovered.coverage, TraceCoverage::Partial);
    assert_eq!(recovered.otlp_export_coverage, Some(TraceCoverage::Partial));

    // Wire client WITHOUT run_observability capability must receive UnsupportedCapability.
    let mut caps = somad_offered_capabilities();
    caps.remove(&Capability::RunObservability);
    let (mut stream, mut decoder) = tn.connect_wire(caps).await;
    send_frame(
        &mut stream,
        &SomadClientFrame::Request(synapse::envelopes::RequestEnvelope {
            id: RequestId(1),
            body: SomadRequest::GetRunTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                run_id,
                selection_generation: 1,
                anchor_step_id: None,
                expected_through_run_seq: None,
                cursor: None,
            },
        }),
    )
    .await;
    let resp = recv_frame(&mut stream, &mut decoder).await;
    match resp {
        SomadServerFrame::Error(err) => assert_eq!(err.code, ErrorCode::UnsupportedCapability),
        other => panic!("expected UnsupportedCapability error, got {other:?}"),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
async fn obs_03_multibyte_cross_chunk_search_paging_expiry_and_terminal_snapshot() {
    let tn = TempNode::start();
    let host_id = HostId::from_uuid(tn.node.config.host.id);
    let ctx = tn.owner_ctx();

    let run_id = RunId::from_uuid(Uuid::new_v4());
    let step_id = Uuid::new_v4();
    tn.node
        .trace_journal
        .start_run(run_id, TraceProvenance::default(), vec![])
        .await;
    tn.node
        .trace_journal
        .record_step_start(
            run_id,
            step_id,
            None,
            None,
            TraceStepKind::Tool,
            "big_multibyte_tool",
            TraceContentType::TextPlain,
            TraceContentType::TextPlain,
            BTreeMap::new(),
        )
        .await;

    let mut expected = String::new();
    for i in 0..2500 {
        let piece = format!("line-{i}-İSTANBUL-é-😀\n");
        expected.push_str(&piece);
        tn.node
            .trace_journal
            .record_step_chunk(
                run_id,
                step_id,
                None,
                TracePayloadField::Result,
                TraceContentType::TextPlain,
                &piece,
            )
            .await;
    }
    expected.push_str("NEEDLE_TOKEN");
    tn.node
        .trace_journal
        .record_step_chunk(
            run_id,
            step_id,
            None,
            TracePayloadField::Result,
            TraceContentType::TextPlain,
            "NEEDLE_",
        )
        .await;
    tn.node
        .trace_journal
        .record_step_chunk(
            run_id,
            step_id,
            None,
            TracePayloadField::Result,
            TraceContentType::TextPlain,
            "TOKEN",
        )
        .await;
    tn.node
        .trace_journal
        .record_step_finish(
            run_id,
            step_id,
            None,
            TraceStepStatus::Succeeded,
            Some(120),
            BTreeMap::new(),
            vec![],
            Some(StepUsageMetrics {
                tokens_in: Some(1000),
                tokens_out: Some(200),
                tokens_cached: Some(970),
                cost_usd_micros: Some(0),
                billable: true,
            }),
            None,
        )
        .await;

    let search_resp = tn
        .node
        .request_with_context(
            &ctx,
            RequestId(1),
            SomadRequest::SearchRunTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                run_id,
                selection_generation: 1,
                query: "needle_token".to_owned(),
                kinds: vec![TraceStepKind::Tool],
                statuses: vec![TraceStepStatus::Succeeded],
                expected_through_run_seq: None,
                cursor: None,
            },
        )
        .await
        .unwrap();
    let SomadResponse::RunTraceSearch {
        hits,
        through_run_seq,
        ..
    } = search_resp
    else {
        panic!("expected RunTraceSearch");
    };
    assert_eq!(hits.len(), 1);
    let hit = &hits[0];
    assert_eq!(hit.field, TraceSearchField::Result);
    assert_eq!(
        &expected[hit.byte_offset as usize..(hit.byte_offset + hit.match_byte_len) as usize],
        "NEEDLE_TOKEN"
    );

    // Jump straight to hit.byte_offset.
    let jump_resp = tn
        .node
        .request_with_context(
            &ctx,
            RequestId(2),
            SomadRequest::GetRunStepPayload {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                run_id,
                selection_generation: 1,
                step_id,
                field: TracePayloadField::Result,
                start_byte: Some(hit.byte_offset),
                expected_through_run_seq: Some(through_run_seq),
                cursor: None,
            },
        )
        .await
        .unwrap();
    let SomadResponse::RunStepPayload { data, .. } = jump_resp else {
        panic!("expected RunStepPayload");
    };
    assert!(data.contains("NEEDLE_TOKEN"));

    // Reassemble full Show all payload page by page byte-for-byte.
    let mut rebuilt = String::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = tn
            .node
            .request_with_context(
                &ctx,
                RequestId(3),
                SomadRequest::GetRunStepPayload {
                    profile_id: Uuid::nil(),
                    target_host_id: host_id,
                    run_id,
                    selection_generation: 1,
                    step_id,
                    field: TracePayloadField::Result,
                    start_byte: None,
                    expected_through_run_seq: Some(through_run_seq),
                    cursor: cursor.clone(),
                },
            )
            .await
            .unwrap();
        let SomadResponse::RunStepPayload {
            data, next_cursor, ..
        } = page
        else {
            panic!("expected RunStepPayload");
        };
        rebuilt.push_str(&data);
        if next_cursor.is_none() {
            break;
        }
        cursor = next_cursor;
    }
    assert_eq!(rebuilt, expected);

    // Snapshot while Running, transition to Failed with zero new step mutations,
    // subscribe over wire RunTrace and verify initial snapshot delivers Failed immediately.
    let before = tn
        .node
        .request_with_context(
            &ctx,
            RequestId(4),
            SomadRequest::GetRunTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                run_id,
                selection_generation: 1,
                anchor_step_id: None,
                expected_through_run_seq: None,
                cursor: None,
            },
        )
        .await
        .unwrap();
    let SomadResponse::RunTrace {
        summary: before_sum,
        through_run_seq: last_step_seq,
        ..
    } = before
    else {
        panic!("expected RunTrace");
    };
    assert_eq!(before_sum.status, TraceRunStatus::Running);
    assert_eq!(before_sum.cost_status, CostStatusWire::Reported);
    assert_eq!(before_sum.cost_usd.as_deref(), Some("0.000000"));
    assert_eq!(before_sum.cached_percent, Some(97));

    tn.node
        .trace_journal
        .finish_run(run_id, TraceRunStatus::Failed, None)
        .await;

    let (mut stream, mut decoder) = tn.connect_wire(somad_offered_capabilities()).await;
    send_frame(
        &mut stream,
        &SomadClientFrame::Subscribe(SomadSubscribeRequest {
            id: RequestId(10),
            target: SomadSubscriptionTarget::RunTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                run_id,
                selection_generation: 1,
                after_run_seq: last_step_seq,
                after_summary_revision: Some(before_sum.summary_revision),
            },
            after: None,
            initial_credits: 0,
        }),
    )
    .await;
    let ack = recv_frame(&mut stream, &mut decoder).await;
    assert!(matches!(ack, SomadServerFrame::Subscribed { .. }));
    let snap = recv_frame(&mut stream, &mut decoder).await;
    match snap {
        SomadServerFrame::Snapshot(env) => match env.body {
            SomadSnapshot::RunTrace { summary, .. } => {
                assert_eq!(summary.status, TraceRunStatus::Failed);
                assert!(summary.summary_revision > before_sum.summary_revision);
            }
            other => panic!("expected RunTrace snapshot, got {other:?}"),
        },
        other => panic!("expected Snapshot frame, got {other:?}"),
    }

    // Expire completed run mid-paging -> RevisionConflict, then fresh read -> retention.expired = true.
    assert!(tn.node.trace_journal.expire_run(run_id).await);
    let err = tn
        .node
        .request_with_context(
            &ctx,
            RequestId(5),
            SomadRequest::GetRunTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                run_id,
                selection_generation: 1,
                anchor_step_id: None,
                expected_through_run_seq: Some(last_step_seq),
                cursor: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RevisionConflict);

    let expired_resp = tn
        .node
        .request_with_context(
            &ctx,
            RequestId(6),
            SomadRequest::GetRunTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                run_id,
                selection_generation: 1,
                anchor_step_id: None,
                expected_through_run_seq: None,
                cursor: None,
            },
        )
        .await
        .unwrap();
    let SomadResponse::RunTrace {
        retention, summary, ..
    } = expired_resp
    else {
        panic!("expected RunTrace");
    };
    assert!(retention.expired);
    assert_eq!(summary.status, TraceRunStatus::Expired);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn obs_04_secret_redaction_otlp_http_loopback_and_decoupled_receipt_resolution() {
    let tn = TempNode::start();
    let host_id = HostId::from_uuid(tn.node.config.host.id);
    let ctx = tn.owner_ctx();

    let run_id = RunId::from_uuid(Uuid::new_v4());
    let step_id = Uuid::new_v4();
    tn.node
        .trace_journal
        .start_run(
            run_id,
            TraceProvenance::default(),
            vec!["my_env_secret_value".to_owned()],
        )
        .await;
    tn.node
        .trace_journal
        .record_step_start(
            run_id,
            step_id,
            None,
            None,
            TraceStepKind::Tool,
            "secret_step",
            TraceContentType::TextPlain,
            TraceContentType::TextPlain,
            BTreeMap::new(),
        )
        .await;
    for part in [
        "Bea",
        "rer eyJhbGciOiJIUzI1NiJ9.secret.sig ",
        "gh",
        "p_FIRSTSECOND ",
        "my_env_",
        "secret_value ",
        "-----BEGIN OPEN",
        "SSH PRIVATE KEY-----\nPRIVATE_BODY\n-----END OPENSSH PRIVATE KEY-----",
    ] {
        tn.node
            .trace_journal
            .record_step_chunk(
                run_id,
                step_id,
                None,
                TracePayloadField::Result,
                TraceContentType::TextPlain,
                part,
            )
            .await;
    }
    tn.node
        .trace_journal
        .record_step_finish(
            run_id,
            step_id,
            None,
            TraceStepStatus::Succeeded,
            Some(25),
            BTreeMap::new(),
            vec![],
            None,
            None,
        )
        .await;

    let wal_path = tn
        .node
        .trace_journal
        .runs_dir()
        .join(format!("{}.jsonl", run_id.as_uuid()));
    let wal_raw = fs::read_to_string(&wal_path).unwrap();
    for forbidden in [
        "eyJhbGciOiJIUzI1NiJ9",
        "FIRSTSECOND",
        "my_env_secret_value",
        "PRIVATE_BODY",
    ] {
        assert!(!wal_raw.contains(forbidden), "WAL leaked {forbidden}");
    }

    // Real loopback HTTP/1.1 OTLP collector capture.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let capture = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 65536];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .await;
        req
    });

    let state = tn.node.trace_journal.get_state(run_id).await.unwrap();
    let global = OtlpExportConfig {
        enabled: true,
        protocol: OtlpProtocolConfig::HttpJson,
        endpoint: Some(format!("http://{addr}/v1/traces")),
        ..OtlpExportConfig::default()
    };
    let mut profile = ProfileDefaultsConfig::default();
    profile.observability.otlp_enabled = true;
    profile.observability.payload_mode = OtlpPayloadModeConfig::RedactedPayloads;
    assert!(is_export_allowed_for_profile(&global, &profile, &state));

    let outcome = export_trace_otlp(&global, &profile, &state, &[])
        .await
        .unwrap();
    assert!(outcome.exported);
    assert_eq!(outcome.exported_spans, 1);
    assert_eq!(outcome.coverage, TraceCoverage::Complete);

    let captured = capture.await.unwrap();
    assert!(captured.contains("secret_step"));
    for forbidden in [
        "eyJhbGciOiJIUzI1NiJ9",
        "FIRSTSECOND",
        "my_env_secret_value",
        "PRIVATE_BODY",
    ] {
        assert!(!captured.contains(forbidden), "OTLP leaked {forbidden}");
    }

    // Decoupled resolve_routing_receipt_trace: two receipts share one internal_thread_id.
    let shared_thread = ThreadId::from_uuid(Uuid::new_v4());
    let lead_bot = BotId::from_uuid(Uuid::new_v4());
    let now = Timestamp::parse("2027-01-01T12:00:00Z").unwrap();
    let r_old_id = Uuid::new_v4();
    let r_new_id = Uuid::new_v4();
    let r_sup_id = Uuid::new_v4();
    let run_new = RunId::from_uuid(Uuid::new_v4());
    tn.node
        .trace_journal
        .start_run(run_new, TraceProvenance::default(), vec![])
        .await;

    {
        let mut store = tn.node.store.write().await;
        let _ = store.append(StoredEvent::RoutingReceiptUpserted {
            receipt: RoutingReceipt {
                receipt_id: r_old_id,
                command_id: CommandId::new_v4(),
                profile_id: Uuid::nil(),
                lead_bot_id: lead_bot,
                message_id: ItemId::from_uuid(Uuid::new_v4()),
                routing_revision: 1,
                session_kind: "internal_routing_thread".to_owned(),
                internal_thread_id: Some(shared_thread),
                intake_policy_applied: IntakePolicyWire::TriageOnly,
                project_id: None,
                project_label: None,
                task_id: None,
                target_bot_id: None,
                status: RoutingReceiptStatus::Triaged,
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            routing_revision: 1,
            source_text: None,
        });
        let _ = store.append(StoredEvent::RoutingReceiptUpserted {
            receipt: RoutingReceipt {
                receipt_id: r_new_id,
                command_id: CommandId::new_v4(),
                profile_id: Uuid::nil(),
                lead_bot_id: lead_bot,
                message_id: ItemId::from_uuid(Uuid::new_v4()),
                routing_revision: 2,
                session_kind: "internal_routing_thread".to_owned(),
                internal_thread_id: Some(shared_thread),
                intake_policy_applied: IntakePolicyWire::TriageOnly,
                project_id: None,
                project_label: None,
                task_id: None,
                target_bot_id: None,
                status: RoutingReceiptStatus::Triaged,
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            routing_revision: 2,
            source_text: None,
        });
        let _ = store.append(StoredEvent::RoutingReceiptAttemptBound {
            receipt_id: r_new_id,
            routing_revision: 2,
            internal_thread_id: shared_thread,
            run_id: run_new,
        });
        let _ = store.append(StoredEvent::RoutingReceiptUpserted {
            receipt: RoutingReceipt {
                receipt_id: r_sup_id,
                command_id: CommandId::new_v4(),
                profile_id: Uuid::nil(),
                lead_bot_id: lead_bot,
                message_id: ItemId::from_uuid(Uuid::new_v4()),
                routing_revision: 1,
                session_kind: "internal_routing_thread".to_owned(),
                internal_thread_id: Some(shared_thread),
                intake_policy_applied: IntakePolicyWire::TriageOnly,
                project_id: None,
                project_label: None,
                task_id: None,
                target_bot_id: None,
                status: RoutingReceiptStatus::Superseded,
                created_at: now.clone(),
                updated_at: now,
            },
            routing_revision: 2,
            source_text: None,
        });
    }

    let old_res = tn
        .node
        .request_with_context(
            &ctx,
            RequestId(1),
            SomadRequest::ResolveRoutingReceiptTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                selection_generation: 1,
                receipt_id: r_old_id,
                routing_revision: 1,
            },
        )
        .await
        .unwrap();
    let SomadResponse::RoutingReceiptTrace { outcome, .. } = old_res else {
        panic!("expected RoutingReceiptTrace");
    };
    assert!(matches!(
        outcome,
        RoutingReceiptTraceResolution::NoRun { .. }
    ));

    let new_res = tn
        .node
        .request_with_context(
            &ctx,
            RequestId(2),
            SomadRequest::ResolveRoutingReceiptTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                selection_generation: 1,
                receipt_id: r_new_id,
                routing_revision: 2,
            },
        )
        .await
        .unwrap();
    let SomadResponse::RoutingReceiptTrace { outcome, .. } = new_res else {
        panic!("expected RoutingReceiptTrace");
    };
    assert!(matches!(
        outcome,
        RoutingReceiptTraceResolution::Bound { run_id, .. } if run_id == run_new
    ));

    let sup_err = tn
        .node
        .request_with_context(
            &ctx,
            RequestId(3),
            SomadRequest::ResolveRoutingReceiptTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                selection_generation: 1,
                receipt_id: r_sup_id,
                routing_revision: 1,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(sup_err.code, ErrorCode::RevisionConflict);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn vex_review_regressions_durability_immutability_preview_and_live_stream() {
    let tn = TempNode::start();
    let host_id = HostId::from_uuid(tn.node.config.host.id);
    let j = &tn.node.trace_journal;

    // 1. Preview prefix freeze: 4095 ASCII + 4-byte emoji + '!' must NOT skip emoji and append '!'.
    let run_prev = RunId::from_uuid(Uuid::new_v4());
    let step_prev = Uuid::new_v4();
    j.start_run(run_prev, TraceProvenance::default(), vec![])
        .await;
    j.record_step_start(
        run_prev,
        step_prev,
        None,
        None,
        TraceStepKind::Tool,
        "preview_test",
        TraceContentType::TextPlain,
        TraceContentType::TextPlain,
        BTreeMap::new(),
    )
    .await
    .unwrap();
    let first = format!("{}😀", "x".repeat(4095));
    j.record_step_chunk(
        run_prev,
        step_prev,
        None,
        TracePayloadField::Result,
        TraceContentType::TextPlain,
        &first,
    )
    .await;
    j.record_step_chunk(
        run_prev,
        step_prev,
        None,
        TracePayloadField::Result,
        TraceContentType::TextPlain,
        "!",
    )
    .await;
    let s = j.get_state(run_prev).await.unwrap();
    let preview = &s.spans_in_order()[0].result.preview;
    assert!(format!("{first}!").starts_with(preview));
    assert_eq!(preview.len(), 4095);

    // 2. Post-finish chunk must be rejected and mark coverage Partial.
    j.record_step_finish(
        run_prev,
        step_prev,
        None,
        TraceStepStatus::Succeeded,
        Some(10),
        BTreeMap::new(),
        vec![],
        None,
        None,
    )
    .await
    .unwrap();
    let late = j
        .record_step_chunk(
            run_prev,
            step_prev,
            Some("late".to_owned()),
            TracePayloadField::Result,
            TraceContentType::TextPlain,
            "late!",
        )
        .await;
    assert!(late.is_none());
    let after_late = j.get_state(run_prev).await.unwrap();
    assert_eq!(after_late.coverage, TraceCoverage::Partial);
    assert!(
        !after_late
            .get_field_payload(step_prev, TracePayloadField::Result)
            .unwrap()
            .2
            .contains("late!")
    );

    // 3. Live RunTrace subscription receives terminal summary frame after initial snapshot+replay.
    let run_live = RunId::from_uuid(Uuid::new_v4());
    let step_live = Uuid::new_v4();
    j.start_run(run_live, TraceProvenance::default(), vec![])
        .await;
    j.record_step_start(
        run_live,
        step_live,
        None,
        None,
        TraceStepKind::Tool,
        "live_tool",
        TraceContentType::TextPlain,
        TraceContentType::TextPlain,
        BTreeMap::new(),
    )
    .await
    .unwrap();
    let (mut stream, mut decoder) = tn.connect_wire(somad_offered_capabilities()).await;
    send_frame(
        &mut stream,
        &SomadClientFrame::Subscribe(SomadSubscribeRequest {
            id: RequestId(20),
            target: SomadSubscriptionTarget::RunTrace {
                profile_id: Uuid::nil(),
                target_host_id: host_id,
                run_id: run_live,
                selection_generation: 1,
                after_run_seq: 0,
                after_summary_revision: None,
            },
            after: Some(synapse::ids::Sequence(99)),
            initial_credits: 0,
        }),
    )
    .await;
    assert!(matches!(
        recv_frame(&mut stream, &mut decoder).await,
        SomadServerFrame::Subscribed { .. }
    ));
    assert!(matches!(
        recv_frame(&mut stream, &mut decoder).await,
        SomadServerFrame::Snapshot(_)
    ));
    assert!(matches!(
        recv_frame(&mut stream, &mut decoder).await,
        SomadServerFrame::Event(_)
    ));
    j.finish_run(run_live, TraceRunStatus::Failed, None).await;
    // First frame seals the still-open step as Interrupted (unknown end timing, Partial coverage).
    let sealed_frame = tokio::time::timeout(
        Duration::from_secs(2),
        recv_frame(&mut stream, &mut decoder),
    )
    .await
    .expect("live sealed RunStepUpdated frame must arrive on wire");
    match sealed_frame {
        SomadServerFrame::Event(env) => match env.body {
            synapse::somad::SomadEvent::RunStepUpdated { mutation, .. } => {
                assert_eq!(mutation.op, synapse::somad::TraceMutationOp::Finish);
                assert_eq!(
                    mutation.span.as_ref().unwrap().status,
                    TraceStepStatus::Interrupted
                );
            }
            other => panic!("expected RunStepUpdated(Interrupted), got {other:?}"),
        },
        other => panic!("expected Event frame, got {other:?}"),
    }
    let live_frame = tokio::time::timeout(
        Duration::from_secs(2),
        recv_frame(&mut stream, &mut decoder),
    )
    .await
    .expect("live terminal RunTraceSummaryUpdated frame must arrive on wire");
    match live_frame {
        SomadServerFrame::Event(env) => match env.body {
            synapse::somad::SomadEvent::RunTraceSummaryUpdated { summary, .. } => {
                assert_eq!(summary.status, TraceRunStatus::Failed);
                assert_eq!(summary.coverage, TraceCoverage::Partial);
            }
            other => panic!("expected RunTraceSummaryUpdated, got {other:?}"),
        },
        other => panic!("expected Event frame, got {other:?}"),
    }

    // 4. WAL write failure must not advance through_run_seq or broadcast uncommitted state.
    let run_fail = RunId::from_uuid(Uuid::new_v4());
    j.start_run(run_fail, TraceProvenance::default(), vec![])
        .await;
    let (_, mut rx) = j.subscribe(run_fail).await.unwrap();
    fs::rename(j.runs_dir(), tn.dir.join("moved")).unwrap();
    let failed_mut = j
        .record_step_start(
            run_fail,
            Uuid::new_v4(),
            None,
            None,
            TraceStepKind::Tool,
            "unpersisted",
            TraceContentType::TextPlain,
            TraceContentType::TextPlain,
            BTreeMap::new(),
        )
        .await;
    assert!(failed_mut.is_none());
    let post = j.get_state(run_fail).await.unwrap();
    assert_eq!(post.through_run_seq, 0);
    assert_eq!(post.coverage, TraceCoverage::Partial);
    assert!(rx.try_recv().is_err());
}
