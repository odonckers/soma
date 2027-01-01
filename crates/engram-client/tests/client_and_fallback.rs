//! Integration test suite for `crates/engram-client`.
//!
//! Uses a wire-level `ServiceKind::Engramd` loopback harness (zero `engram` crate
//! dependency) plus a `ManagedEngram` subprocess E2E test resolving `ENGRAM_BIN`
//! or sibling `../engram`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_client::tls::cert_sha256_hex;
use engram_client::{
    ClientConfig, ClientError, DeadlineConfig, EngramClient, EngramEndpoint, ManagedEngram,
    PrimeOutcome, TlsClientConfig, doc_gateway_call, prime_or_degrade,
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use synapse::engram::priming::{
    LeftOutCounts, PrimeAnswer, PrimeBudget, PrimeEvent, PrimeEventKind, PrimeRequest,
    RenderedLayer, StandingLayer, TOKEN_ESTIMATE_RULE, context_hash, standing_hash,
};
use synapse::engram::{
    DocScopeQuery, EngramClientFrame, EngramRequest, EngramResponse, EngramServerFrame,
};
use synapse::envelopes::ResponseEnvelope;
use synapse::error::{ErrorCode, ErrorFrame};
use synapse::framing::{FrameDecoder, MAX_FRAME_BYTES, MAX_HELLO_BYTES, encode_frame};
use synapse::handshake::{
    DEFAULT_HEARTBEAT_MS, FrameLimits, ServerHello, ServerIdentity, ServiceKind,
    VisibilityGrantSummary, WIRE_MAJOR,
};
use synapse::ids::{CertFingerprint, DaemonName, DecisionId, HostId, LogId, WorkspaceId};
use synapse::replay::{ClientResumeDecision, CursorBinding};
use synapse::visibility::{ConnectionRole, DocumentScope, WorkspaceDocVisibility};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

fn tmp_dir(label: &str) -> PathBuf {
    let short = &Uuid::now_v7().simple().to_string()[..8];
    let dir = PathBuf::from(format!("/tmp/ec-{label}-{short}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_server_hello(host_id: HostId, log_id: LogId) -> ServerHello {
    ServerHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Engramd,
        server: ServerIdentity {
            host_id,
            server_name: DaemonName::parse("loopback-engram").unwrap(),
            instance_id: "inst-1".to_owned(),
        },
        log_id,
        high_water: None,
        role: ConnectionRole::Agent,
        visibility: VisibilityGrantSummary {
            principal_id: "bot:test".to_owned(),
            mounted_docs: true,
            allowed_minds: BTreeSet::new(),
        },
        capabilities: BTreeSet::new(),
        limits: FrameLimits {
            max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).unwrap(),
            heartbeat_ms: DEFAULT_HEARTBEAT_MS,
        },
        paired: None,
    }
}

#[allow(clippy::too_many_lines)]
async fn run_mock_engram<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    host_id: HostId,
    log_id: LogId,
    delay: Duration,
    return_forbidden_on_prime: bool,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut decoder = FrameDecoder::new(MAX_HELLO_BYTES);
    let mut buf = vec![0u8; 4096];

    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        if decoder.push_one(&buf[..n]).is_err() {
            return;
        }
        if let Ok(Some(EngramClientFrame::Hello(_))) = decoder.try_next::<EngramClientFrame>() {
            let sh = EngramServerFrame::Hello(sample_server_hello(host_id, log_id));
            let bytes = encode_frame(&sh, MAX_HELLO_BYTES).unwrap();
            let _ = writer.write_all(&bytes).await;
            let _ = writer.flush().await;
            break;
        }
    }
    decoder.set_max_len(MAX_FRAME_BYTES);

    loop {
        match decoder.try_next::<EngramClientFrame>() {
            Ok(Some(EngramClientFrame::Request(req))) => {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let frame = match req.body {
                    EngramRequest::Health => EngramServerFrame::Response(ResponseEnvelope {
                        id: req.id,
                        body: EngramResponse::Health {
                            status: "ok".to_owned(),
                            server_name: DaemonName::parse("loopback-engram").unwrap(),
                            version: "0.1.0".to_owned(),
                            policy_version: "1".to_owned(),
                            vault_count: 1,
                            min_policy_generations: BTreeMap::new(),
                        },
                    }),
                    EngramRequest::Prime(pr) if return_forbidden_on_prime => {
                        let _ = pr;
                        EngramServerFrame::Error(ErrorFrame::request(
                            req.id,
                            ErrorCode::Forbidden,
                            "priming refused",
                            false,
                        ))
                    }
                    EngramRequest::Prime(pr) => {
                        let standing_text = "<memories layer=\"standing\"></memories>".to_owned();
                        let s_hash = standing_hash(&standing_text);
                        let ctx = context_hash(&standing_text, "", "");
                        let unchanged = pr.standing_hash.as_deref() == Some(s_hash.as_str());
                        EngramServerFrame::Response(ResponseEnvelope {
                            id: req.id,
                            body: EngramResponse::Prime(PrimeAnswer {
                                standing: StandingLayer {
                                    hash: s_hash,
                                    unchanged,
                                    text: if unchanged { None } else { Some(standing_text) },
                                    items: None,
                                },
                                cued: RenderedLayer {
                                    text: String::new(),
                                    items: Vec::new(),
                                },
                                recent: RenderedLayer {
                                    text: String::new(),
                                    items: Vec::new(),
                                },
                                terminology:
                                    synapse::engram::priming::RenderedTerminologyLayer::default(),
                                left_out: LeftOutCounts::default(),
                                token_estimate: TOKEN_ESTIMATE_RULE.to_owned(),
                                decision_id: DecisionId::new_v4(),
                                context_hash: ctx,
                                policy_version: "1".to_owned(),
                            }),
                        })
                    }
                    _ => EngramServerFrame::Error(ErrorFrame::request(
                        req.id,
                        ErrorCode::UnknownMethod,
                        "unsupported in mock",
                        false,
                    )),
                };
                let bytes = encode_frame(&frame, MAX_FRAME_BYTES).unwrap();
                if writer.write_all(&bytes).await.is_err() {
                    return;
                }
                let _ = writer.flush().await;
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                let n = match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                if decoder.push(&buf[..n]).is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unix_standing_cache_degradation_and_security_propagation() {
    let dir = tmp_dir("unix-client");
    let sock = dir.join("engramd.sock");
    let host_id = HostId::new_v4();
    let log_id = LogId::new_v4();

    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        run_mock_engram(stream, host_id, log_id, Duration::ZERO, false).await;
    });

    let client = EngramClient::connect(ClientConfig::unix(&sock))
        .await
        .unwrap();
    let health = client.health(None).await.unwrap();
    assert_eq!(health.status, "ok");

    // Cursor mismatch on rotated LogId -> DiscardAllAndSnapshot.
    let old_cursor = CursorBinding {
        service: ServiceKind::Engramd,
        host_id,
        tls_fingerprint: None,
        log_id: LogId::new_v4(),
        role: ConnectionRole::Agent,
        principal: "bot:test".to_owned(),
        sequence: synapse::ids::Sequence(5),
        profile_id: None,
        workspaces_by_host: std::collections::BTreeMap::new(),
        roster_revision: None,
        policy_generation: None,
    };
    assert_eq!(
        client.validate_cursor(&old_cursor),
        ClientResumeDecision::DiscardAllAndSnapshot
    );

    // Standing cache round-trip.
    let req = PrimeRequest {
        channel_id: Some("ch-1".to_owned()),
        event: PrimeEvent {
            kind: PrimeEventKind::Message,
            text: "hello".to_owned(),
            subject_ids: Vec::new(),
        },
        budget: PrimeBudget::default(),
        standing_hash: None,
    };
    let p1 = client.prime(req.clone(), None, None).await.unwrap();
    assert!(!p1.standing.unchanged);
    let mut req2 = req;
    req2.standing_hash = Some(p1.standing.hash.clone());
    let p2 = client.prime(req2, None, None).await.unwrap();
    assert!(p2.standing.unchanged);

    // Offline client degrades prime_or_degrade and maps doc_gateway_call to EngramUnavailable.
    let deg = prime_or_degrade(
        None,
        PrimeRequest {
            channel_id: None,
            event: PrimeEvent {
                kind: PrimeEventKind::Message,
                text: "hi".to_owned(),
                subject_ids: Vec::new(),
            },
            budget: PrimeBudget::default(),
            standing_hash: None,
        },
        None,
        None,
    )
    .await
    .unwrap();
    assert!(matches!(deg, PrimeOutcome::Degraded { .. }));

    let doc_err = doc_gateway_call(None, EngramRequest::MountList, None)
        .await
        .unwrap_err();
    match doc_err {
        ClientError::Server(ef) => assert_eq!(ef.code, ErrorCode::EngramUnavailable),
        other => panic!("expected EngramUnavailable, got {other:?}"),
    }

    drop(client);
    let _ = server.await;

    // Stalled server past prime deadline degrades within deadline.
    let slow_sock = dir.join("slow.sock");
    let slow_listener = UnixListener::bind(&slow_sock).unwrap();
    fs::set_permissions(&slow_sock, fs::Permissions::from_mode(0o600)).unwrap();
    let slow_srv = tokio::spawn(async move {
        let (stream, _) = slow_listener.accept().await.unwrap();
        run_mock_engram(stream, host_id, log_id, Duration::from_millis(500), false).await;
    });
    let mut slow_cfg = ClientConfig::unix(&slow_sock);
    slow_cfg.deadlines = DeadlineConfig {
        prime: Duration::from_millis(80),
        ..DeadlineConfig::default()
    };
    let slow_client = EngramClient::connect(slow_cfg).await.unwrap();
    let t0 = Instant::now();
    let outcome = prime_or_degrade(
        Some(&slow_client),
        PrimeRequest {
            channel_id: None,
            event: PrimeEvent {
                kind: PrimeEventKind::Message,
                text: "slow".to_owned(),
                subject_ids: Vec::new(),
            },
            budget: PrimeBudget::default(),
            standing_hash: None,
        },
        None,
        Some(Duration::from_millis(80)),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, PrimeOutcome::Degraded { .. }));
    assert!(t0.elapsed() < Duration::from_millis(400));
    drop(slow_client);
    slow_srv.abort();

    // Forbidden error must propagate as hard error, never degrade.
    let forb_sock = dir.join("forb.sock");
    let forb_listener = UnixListener::bind(&forb_sock).unwrap();
    fs::set_permissions(&forb_sock, fs::Permissions::from_mode(0o600)).unwrap();
    let forb_srv = tokio::spawn(async move {
        let (stream, _) = forb_listener.accept().await.unwrap();
        run_mock_engram(stream, host_id, log_id, Duration::ZERO, true).await;
    });
    let forb_client = EngramClient::connect(ClientConfig::unix(&forb_sock))
        .await
        .unwrap();
    let err = prime_or_degrade(
        Some(&forb_client),
        PrimeRequest {
            channel_id: None,
            event: PrimeEvent {
                kind: PrimeEventKind::Message,
                text: "forb".to_owned(),
                subject_ids: Vec::new(),
            },
            budget: PrimeBudget::default(),
            standing_hash: None,
        },
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(err.is_security_or_protocol_error());
    drop(forb_client);
    let _ = forb_srv.await;

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tls13_pin_match_and_fail_closed_mismatch() {
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let pin = CertFingerprint::parse(&cert_sha256_hex(cert_der.as_ref())).unwrap();
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host_id = HostId::new_v4();
    let log_id = LogId::new_v4();

    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        run_mock_engram(tls, host_id, log_id, Duration::ZERO, false).await;
                    }
                });
            }
        }
    });

    // Valid pin succeeds.
    let ok_cfg = ClientConfig {
        endpoint: EngramEndpoint::TcpTls {
            addr: addr.to_string(),
            server_name: "localhost".to_owned(),
            tls: TlsClientConfig {
                pinned_fingerprint: Some(pin),
                ..TlsClientConfig::default()
            },
        },
        client_name: "engram-client-test".to_owned(),
        client_version: "0.1.0".to_owned(),
        auth: None,
        deadlines: DeadlineConfig::default(),
    };
    let client = EngramClient::connect(ok_cfg).await.unwrap();
    assert_eq!(client.health(None).await.unwrap().status, "ok");
    drop(client);

    // Wrong pin fails closed with ClientError::Tls.
    let bad_pin = CertFingerprint::parse(&"f".repeat(64)).unwrap();
    let bad_cfg = ClientConfig {
        endpoint: EngramEndpoint::TcpTls {
            addr: addr.to_string(),
            server_name: "localhost".to_owned(),
            tls: TlsClientConfig {
                pinned_fingerprint: Some(bad_pin),
                ..TlsClientConfig::default()
            },
        },
        client_name: "engram-client-test".to_owned(),
        client_version: "0.1.0".to_owned(),
        auth: None,
        deadlines: DeadlineConfig::default(),
    };
    let Err(err) = EngramClient::connect(bad_cfg).await else {
        panic!("expected TLS pin mismatch error");
    };
    assert!(
        matches!(err, ClientError::Tls(_)),
        "expected ClientError::Tls, got {err:?}"
    );
    let _ = srv.await;
}

#[tokio::test]
async fn managed_engram_subprocess_e2e() {
    let bin_path = std::env::var_os("ENGRAM_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            let exe = std::env::current_exe().ok()?;
            let sibling = exe.parent()?.parent()?.join("engram");
            sibling.exists().then_some(sibling)
        });
    let Some(engram_bin) = bin_path else {
        return;
    };

    let dir = tmp_dir("managed-e2e");
    let sock = dir.join("engramd.sock");
    let state = dir.join("state");
    let ws_id = WorkspaceId::new_v4();
    let ws_vault = Uuid::now_v7();
    let cfg_path = dir.join("engram.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
schema_version = 1
mode = "personal"

[server]
id = "019412a0-0000-7000-8000-000000000002"
name = "managed-engram"
state_dir = "{}"
listen_unix = "{}"

[vaults.ws]
id = "{ws_vault}"
kind = "workspace_docs"
workspace_id = "{ws_id}"
"#,
            state.display(),
            sock.display()
        ),
    )
    .unwrap();

    let managed = ManagedEngram::spawn(&engram_bin, &cfg_path, &sock, Duration::from_secs(5))
        .await
        .unwrap();
    let client = EngramClient::connect(ClientConfig::unix(managed.socket_path()))
        .await
        .unwrap();
    assert_eq!(client.health(None).await.unwrap().status, "ok");

    let doc = client
        .doc_create(
            DocumentScope::Workspace {
                workspace_id: ws_id,
                folder_id: None,
                visibility: WorkspaceDocVisibility::Workspace,
            },
            "Architecture".to_owned(),
            "# Architecture\n\nEngram works.".to_owned(),
            BTreeMap::new(),
            None,
        )
        .await
        .unwrap();
    let fetched = client.doc_get(doc.doc_id, Some(ws_id), None).await.unwrap();
    assert_eq!(fetched.title, "Architecture");

    let list = client
        .doc_list(
            DocScopeQuery::Workspace {
                workspace_id: ws_id,
                folder_id: None,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(list.len(), 0); // local personal owner has workspace_id = None unless scoped

    drop(client);
    managed.shutdown().await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn coalesced_snapshot_and_shared_prime_deadline() {
    let dir = tmp_dir("coalesced");
    let sock = dir.join("c.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut decoder = FrameDecoder::new(MAX_HELLO_BYTES);
        let mut buf = vec![0u8; 4096];
        loop {
            let n = reader.read(&mut buf).await.unwrap();
            if n == 0 {
                return;
            }
            decoder.push_one(&buf[..n]).unwrap();
            if let Ok(Some(EngramClientFrame::Hello(_))) = decoder.try_next::<EngramClientFrame>() {
                let sh = EngramServerFrame::Hello(sample_server_hello(
                    HostId::new_v4(),
                    LogId::new_v4(),
                ));
                writer
                    .write_all(&encode_frame(&sh, MAX_HELLO_BYTES).unwrap())
                    .await
                    .unwrap();
                break;
            }
        }
        decoder.set_max_len(MAX_FRAME_BYTES);
        loop {
            match decoder.try_next::<EngramClientFrame>() {
                Ok(Some(EngramClientFrame::Subscribe(sub))) => {
                    use synapse::envelopes::{SnapshotEnvelope, SubscribedAck};
                    let sid = synapse::ids::SubscriptionId(1);
                    let pair = [
                        encode_frame(
                            &EngramServerFrame::Subscribed {
                                id: sub.id,
                                ack: SubscribedAck {
                                    subscription_id: sid,
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                        encode_frame(
                            &EngramServerFrame::Snapshot(SnapshotEnvelope {
                                subscription_id: sid,
                                at_sequence: None,
                                body: synapse::engram::EngramSnapshot::Memories {
                                    mind: synapse::visibility::MindScope::Person,
                                    memories: Vec::new(),
                                },
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    ]
                    .concat();
                    writer.write_all(&pair).await.unwrap();
                }
                Ok(Some(EngramClientFrame::Request(req))) => {
                    let frame = match req.body {
                        EngramRequest::Health => EngramServerFrame::Response(ResponseEnvelope {
                            id: req.id,
                            body: EngramResponse::Health {
                                status: "ok".to_owned(),
                                server_name: DaemonName::parse("loopback-engram").unwrap(),
                                version: "0.1.0".to_owned(),
                                policy_version: "1".to_owned(),
                                vault_count: 1,
                                min_policy_generations: BTreeMap::new(),
                            },
                        }),
                        EngramRequest::Prime(_) => {
                            tokio::time::sleep(Duration::from_millis(95)).await;
                            let st = "<memories layer=\"standing\"></memories>".to_owned();
                            let h = standing_hash(&st);
                            let ctx = context_hash(&st, "", "");
                            EngramServerFrame::Response(ResponseEnvelope {
                                id: req.id,
                                body: EngramResponse::Prime(PrimeAnswer {
                                    standing: StandingLayer {
                                        hash: h,
                                        unchanged: true,
                                        text: None,
                                        items: None,
                                    },
                                    cued: RenderedLayer {
                                        text: String::new(),
                                        items: Vec::new(),
                                    },
                                    recent: RenderedLayer {
                                        text: String::new(),
                                        items: Vec::new(),
                                    },
                                    terminology:
                                        synapse::engram::priming::RenderedTerminologyLayer::default(
                                        ),
                                    left_out: LeftOutCounts::default(),
                                    token_estimate: TOKEN_ESTIMATE_RULE.to_owned(),
                                    decision_id: DecisionId::new_v4(),
                                    context_hash: ctx,
                                    policy_version: "1".to_owned(),
                                }),
                            })
                        }
                        _ => continue,
                    };
                    if writer
                        .write_all(&encode_frame(&frame, MAX_FRAME_BYTES).unwrap())
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    let n = match reader.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    if decoder.push(&buf[..n]).is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });

    let client = EngramClient::connect(ClientConfig::unix(&sock))
        .await
        .unwrap();
    let (_, mut rx) = client
        .subscribe(
            synapse::engram::EngramSubscriptionTarget::Memories {
                mind: synapse::visibility::MindScope::Person,
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(engram_client::SubscriptionItem::Subscribed(_))
    ));
    client.health(None).await.unwrap();
    assert!(matches!(
        rx.try_recv(),
        Ok(engram_client::SubscriptionItem::Snapshot(_))
    ));

    let req = PrimeRequest {
        channel_id: Some("ch-1".to_owned()),
        event: PrimeEvent {
            kind: PrimeEventKind::Message,
            text: "hello".to_owned(),
            subject_ids: Vec::new(),
        },
        budget: PrimeBudget::default(),
        standing_hash: Some(standing_hash("<memories layer=\"standing\"></memories>")),
    };
    let t0 = Instant::now();
    let outcome = prime_or_degrade(Some(&client), req, None, None)
        .await
        .unwrap();
    assert!(matches!(outcome, PrimeOutcome::Degraded { .. }));
    assert!(
        t0.elapsed() < Duration::from_millis(180),
        "shared prime deadline overran: {:?}",
        t0.elapsed()
    );

    drop(client);
    let _ = server.await;
    let _ = fs::remove_dir_all(&dir);
}
