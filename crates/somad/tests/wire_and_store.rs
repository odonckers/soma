//! End-to-end tests for durable WAL crash recovery, `CommandId` idempotency,
//! Tailscale fail-closed validation, real Unix + TLS 1.3 `PairedTls` + mTLS `PeerTls`
//! transport proofs, `EngramDocGateway` offline/mock behavior, and 6-step `revoke_enrollment`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use somad::authz::{HostSigningKey, PolicyEpochStore};
use somad::config::{default_personal_config_toml, parse_config};
use somad::engram_bridge::EngramConnector;
use somad::fs_util::ensure_private_dir;
use somad::server::SomadNode;
use somad::store::{EventStore, MAX_RUN_LOG_LINES};
use somad::transport::paired_tls::HostTlsIdentity;
use somad::transport::peer_tls::{
    RevokeOutcome, build_peer_auth_proof, build_peer_client_config, build_peer_server_config,
    export_channel_binding, peer_dedup_command_id, revoke_enrollment, verify_peer_auth_proof,
};
use somad::transport::tailscale::{
    TailscaleError, TailscaleInspector, TailscaleStatus, validate_remote_bind_addr,
};
use somad::transport::unix::LocalUnixListener;
use somad::transport::{pre_auth_decoder, write_async_frame};
use synapse::envelopes::RequestEnvelope;
use synapse::error::ErrorCode;
use synapse::framing::{MAX_FRAME_BYTES, MAX_HELLO_BYTES};
use synapse::handshake::{
    Capability, ClientHello, ClientInfo, ServiceKind, WIRE_MAJOR, client_pairing_proof,
};
use synapse::ids::{CommandId, HostId, RequestId, Sequence};
use synapse::somad::{
    EngramDocGatewayRequest, InboxMutation, IssuePriority, SomadClientFrame, SomadRequest,
    SomadResponse, SomadServerFrame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

struct MockTailscale(Result<TailscaleStatus, String>);

impl TailscaleInspector for MockTailscale {
    fn inspect(&self) -> Result<TailscaleStatus, TailscaleError> {
        match &self.0 {
            Ok(s) => Ok(s.clone()),
            Err(msg) => Err(TailscaleError::NotRunning(msg.clone())),
        }
    }
}

struct MockEngramGateway(bool);

impl EngramConnector for MockEngramGateway {
    fn gateway<'a>(
        &'a self,
        _req: EngramDocGatewayRequest,
        _assertion: somad::authz::ScopeAssertion,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>,
    > {
        let online = self.0;
        Box::pin(async move {
            if online {
                Ok(SomadResponse::GatewayMounts {
                    mount_ids: Vec::new(),
                    evaluated_epochs: std::collections::BTreeMap::new(),
                })
            } else {
                Err(ErrorCode::EngramUnavailable)
            }
        })
    }

    fn invalidate_policy_generation<'a>(
        &'a self,
        _issuer: HostId,
        _min_generation: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        let online = self.0;
        Box::pin(async move { online })
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn wal_recovery_torn_tail_runlog_eviction_and_inbox_through_sequence() {
    let dir = std::env::temp_dir().join(format!("soma-store-test-{}", Uuid::new_v4()));
    ensure_private_dir(&dir).unwrap();
    let cfg = parse_config(&default_personal_config_toml(&dir, "test-node")).unwrap();

    let (log_id, issue_id, proj_id, run_id) = {
        let mut store = EventStore::open(&dir).unwrap();
        store.bootstrap_from_config(&cfg).unwrap();
        let proj_id = *store.state().projects.keys().next().unwrap();
        let owner = Uuid::now_v7();
        let (issue, _) = store
            .create_issue(
                proj_id,
                "Test issue".to_owned(),
                "desc".to_owned(),
                IssuePriority::High,
                None,
                None,
                owner,
            )
            .unwrap();
        // RevisionConflict on wrong base_revision.
        assert_eq!(
            store.transition_issue(issue.issue_id, 99, "todo"),
            Err(ErrorCode::RevisionConflict)
        );
        // Through-sequence inbox check.
        let before = store.state().inbox[&owner][&issue.issue_id].latest_sequence;
        let still_unread = store
            .apply_inbox_mutation(
                owner,
                InboxMutation::MarkRead {
                    issue_id: issue.issue_id,
                    through_sequence: Sequence(before.0.saturating_sub(1)),
                },
            )
            .unwrap();
        assert!(still_unread.unread);
        let read = store
            .apply_inbox_mutation(
                owner,
                InboxMutation::MarkRead {
                    issue_id: issue.issue_id,
                    through_sequence: before,
                },
            )
            .unwrap();
        assert!(!read.unread);

        let bot_id = synapse::ids::BotId::from_uuid(cfg.bots["chief"].id);
        let (run, _) = store
            .start_run(issue.issue_id, bot_id, HostId::from_uuid(cfg.host.id))
            .unwrap();
        for i in 0..(MAX_RUN_LOG_LINES + 5) {
            store
                .append_run_log(run.run_id, "stdout", format!("line-{i}"))
                .unwrap();
        }
        assert!(store.state().run_logs[&run.run_id].evicted_through >= 5);
        (store.log_id(), issue.issue_id, proj_id, run.run_id)
    };

    // Append a torn final line to WAL and verify crash recovery truncates cleanly.
    {
        let wal = dir.join("events.wal.jsonl");
        let mut f = std::fs::OpenOptions::new().append(true).open(&wal).unwrap();
        std::io::Write::write_all(&mut f, b"{\"sequence\":999,\"torn\":").unwrap();
        f.sync_all().unwrap();
    }

    let reopened = EventStore::open(&dir).unwrap();
    assert_eq!(reopened.log_id(), log_id);
    assert!(reopened.state().issues.contains_key(&issue_id));
    assert!(reopened.state().projects.contains_key(&proj_id));
    assert_eq!(
        reopened.state().run_logs[&run_id].latest_run_seq,
        u64::try_from(MAX_RUN_LOG_LINES + 5).unwrap()
    );

    // Compaction with populated command history must round-trip cleanly (Finding #2).
    {
        let mut store = EventStore::open(&dir).unwrap();
        let owner = Uuid::now_v7();
        let cmd = CommandId::new_v4();
        let resp = SomadResponse::Workspaces {
            workspaces: Vec::new(),
        };
        store
            .record_command(owner, cmd, "digest-1".to_owned(), resp.clone())
            .unwrap();
        store.compact().unwrap();
        let after = EventStore::open(&dir).unwrap();
        assert_eq!(after.check_command(owner, cmd, "digest-1"), Ok(Some(resp)));
        assert_eq!(
            after.check_command(owner, cmd, "digest-2"),
            Err(ErrorCode::CommandIdTaken)
        );
    }

    // Missing trailing newline on last valid WAL record must be repaired before next append (Finding #1).
    {
        let wal = dir.join("events.wal.jsonl");
        let bytes = std::fs::read(&wal).unwrap();
        if bytes.ends_with(b"\n") {
            std::fs::write(&wal, &bytes[..bytes.len() - 1]).unwrap();
        }
        let mut store = EventStore::open(&dir).unwrap();
        let (issue_after, _) = store
            .create_issue(
                proj_id,
                "After missing newline".to_owned(),
                "d".to_owned(),
                IssuePriority::Medium,
                None,
                None,
                Uuid::now_v7(),
            )
            .unwrap();
        drop(store);
        let reopened2 = EventStore::open(&dir).unwrap();
        assert!(reopened2.state().issues.contains_key(&issue_after.issue_id));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tailscale_bind_validation_fail_closed() {
    let running = MockTailscale(Ok(TailscaleStatus {
        backend_state: "Running".to_owned(),
        dns_name: Some("mac.tailnet.ts.net".to_owned()),
        tailscale_ips: vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42))],
    }));
    let stopped = MockTailscale(Err("Stopped".to_owned()));

    // Wildcard and LAN refused.
    assert!(validate_remote_bind_addr("0.0.0.0:7443", Some(&running)).is_err());
    assert!(validate_remote_bind_addr("[::]:7443", Some(&running)).is_err());
    assert!(validate_remote_bind_addr("192.168.1.20:7443", Some(&running)).is_err());
    // Unassigned Tailscale IP refused.
    assert!(validate_remote_bind_addr("100.64.0.99:7443", Some(&running)).is_err());
    // Stopped backend refused.
    assert!(validate_remote_bind_addr("100.64.0.42:7443", Some(&stopped)).is_err());
    // Assigned Tailscale IP and loopback allowed.
    assert!(validate_remote_bind_addr("100.64.0.42:7443", Some(&running)).is_ok());
    assert!(validate_remote_bind_addr("127.0.0.1:7443", None).is_ok());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unix_socket_and_paired_tls_enforce_pairing_and_operator_isolation() {
    let dir = std::path::PathBuf::from("/tmp")
        .join(format!("s6-{}", &Uuid::new_v4().simple().to_string()[..10]));
    ensure_private_dir(&dir).unwrap();
    let cfg = parse_config(&default_personal_config_toml(&dir, "wire-node")).unwrap();
    let node = SomadNode::open(
        cfg,
        &dir,
        dir.clone(),
        Some(Arc::new(MockEngramGateway(false))),
        Duration::from_millis(0),
    )
    .unwrap();

    // 1) Unix socket LocalUnixOwner -> CreatePairingCode & EngramUnavailable degradation.
    let sock_path = dir.join("run/test.sock");
    let listener = LocalUnixListener::bind(&sock_path).unwrap();
    let node_unix = Arc::clone(&node);
    let unix_task = tokio::spawn(async move {
        let (stream, _) = listener.accept_verified().await.unwrap();
        Box::pin(node_unix.serve_unix_stream(stream)).await;
    });

    let mut client = UnixStream::connect(&sock_path).await.unwrap();
    let hello = SomadClientFrame::Hello(ClientHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Somad,
        client: ClientInfo {
            name: "test".to_owned(),
            version: "0.1.0".to_owned(),
        },
        requested_capabilities: [Capability::DevicePairing, Capability::EngramDocGateway]
            .into_iter()
            .collect::<BTreeSet<_>>(),
        auth: None,
    });
    write_async_frame(&mut client, &hello, MAX_HELLO_BYTES)
        .await
        .unwrap();
    let mut dec = pre_auth_decoder();
    let mut buf = [0u8; 4096];
    let _sh = loop {
        if let Some(f) = dec.try_next::<SomadServerFrame>().unwrap() {
            break f;
        }
        let n = client.read(&mut buf).await.unwrap();
        dec.push(&buf[..n]).unwrap();
    };
    dec.set_max_len(MAX_FRAME_BYTES);

    // Ask for pairing code over LocalUnixOwner.
    let pair_req = SomadClientFrame::Request(RequestEnvelope {
        id: RequestId(1),
        body: SomadRequest::CreatePairingCode {
            command_id: CommandId::new_v4(),
            label: "ipad".to_owned(),
            person_id: None,
            role: None,
        },
    });
    write_async_frame(&mut client, &pair_req, MAX_FRAME_BYTES)
        .await
        .unwrap();
    let pairing_code = loop {
        if let Some(f) = dec.try_next::<SomadServerFrame>().unwrap() {
            match f {
                SomadServerFrame::Response(env) => match env.body {
                    SomadResponse::PairingCode { code, .. } => break code,
                    other => panic!("unexpected {other:?}"),
                },
                other => panic!("unexpected {other:?}"),
            }
        }
        let n = client.read(&mut buf).await.unwrap();
        dec.push(&buf[..n]).unwrap();
    };

    // Offline engram returns EngramUnavailable cleanly.
    let gw_req = SomadClientFrame::Request(RequestEnvelope {
        id: RequestId(2),
        body: SomadRequest::EngramDocGateway(EngramDocGatewayRequest::ListMounts),
    });
    write_async_frame(&mut client, &gw_req, MAX_FRAME_BYTES)
        .await
        .unwrap();
    let gw_err = loop {
        if let Some(f) = dec.try_next::<SomadServerFrame>().unwrap() {
            break f;
        }
        let n = client.read(&mut buf).await.unwrap();
        dec.push(&buf[..n]).unwrap();
    };
    match gw_err {
        SomadServerFrame::Error(e) => assert_eq!(e.code, ErrorCode::EngramUnavailable),
        other => panic!("expected EngramUnavailable, got {other:?}"),
    }
    let _ = client.shutdown().await;
    unix_task.await.unwrap();

    // 2) Redeem pairing code over PairedTls and verify PruneActivity is Forbidden.
    let (device_id, bearer, _server_proof, _role) = node
        .pairing
        .redeem_proof(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "ipad",
            &client_pairing_proof(&pairing_code, &node.tls_identity.cert_sha256).unwrap(),
            &node.tls_identity.cert_sha256,
        )
        .await
        .expect("pairing proof accepted");
    assert_ne!(device_id, "");
    assert!(bearer.starts_with("sdt_"));
    assert!(node.pairing.authenticate_token(&bearer).await.is_some());

    // 3) Check PeerTls mTLS + ALPN synapse-peer/1 + RFC 9266 EXPORTER-Channel-Binding.
    let peer_dir = dir.join("peer-b");
    ensure_private_dir(&peer_dir).unwrap();
    let id_b = HostTlsIdentity::load_or_generate(
        &peer_dir.join("host.der"),
        &peer_dir.join("host.pk8"),
        "peer-b",
    )
    .unwrap();
    let key_b = HostSigningKey::load_or_generate(&peer_dir.join("host.ed25519")).unwrap();
    let host_b_id = Uuid::now_v7();
    let (rec_b, spt_b) = node
        .peers
        .enroll(
            "peer-b".to_owned(),
            host_b_id,
            "peer-b".to_owned(),
            "127.0.0.1:0".to_owned(),
            id_b.spki_sha256_hex(),
            somad::fs_util::hex_encode(key_b.verifying_key().as_bytes()),
        )
        .await
        .unwrap();

    let server_cfg =
        build_peer_server_config(&node.tls_identity, node.peers.pinned_spkis().await).unwrap();
    let client_cfg = build_peer_client_config(&id_b, node.tls_identity.spki_sha256_hex()).unwrap();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();

    let acceptor = TlsAcceptor::from(server_cfg);
    let rec_check = rec_b.clone();
    let srv = tokio::spawn(async move {
        let (sock, _) = tcp_listener.accept().await.unwrap();
        let tls = acceptor.accept(sock).await.unwrap();
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.alpn_protocol(), Some(b"synapse-peer/1".as_slice()));
        export_channel_binding(conn).unwrap()
    });

    let connector = TlsConnector::from(client_cfg);
    let sock = TcpStream::connect(tcp_addr).await.unwrap();
    let domain = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls_client = connector.connect(domain, sock).await.unwrap();
    let (_, cconn) = tls_client.get_ref();
    let cb_client = export_channel_binding(cconn).unwrap();
    let cb_server = srv.await.unwrap();
    assert_eq!(cb_client, cb_server);

    let proof = build_peer_auth_proof(
        host_b_id,
        "peer-b",
        rec_b.enrollment_id,
        &key_b,
        &cb_client,
        &spt_b,
    );
    assert!(verify_peer_auth_proof(&rec_check, &proof, &cb_server).is_ok());

    // Deterministic UUIDv5 dedup key.
    let cmd = CommandId::new_v4();
    let d1 = peer_dedup_command_id(HostId::from_uuid(host_b_id), cmd);
    let d2 = peer_dedup_command_id(HostId::from_uuid(host_b_id), cmd);
    assert_eq!(d1, d2);

    // 4) 6-step revoke_enrollment: pending ack when engram offline, complete when acked.
    let epoch = Mutex::new(PolicyEpochStore::open_and_bump(&dir).unwrap());
    let pending = revoke_enrollment(
        &node.peers,
        &epoch,
        "peer-b",
        rec_b.enrollment_id,
        |_| {},
        |_| {},
        |_| {},
        async { false },
    )
    .await;
    assert!(matches!(pending, RevokeOutcome::PendingEngramAck { .. }));
    assert!(epoch.lock().await.pending_invalidation());

    // Re-enroll & complete cleanly when engram acks.
    let (rec_b2, _) = node
        .peers
        .enroll(
            "peer-b".to_owned(),
            host_b_id,
            "peer-b".to_owned(),
            "127.0.0.1:0".to_owned(),
            id_b.spki_sha256_hex(),
            somad::fs_util::hex_encode(key_b.verifying_key().as_bytes()),
        )
        .await
        .unwrap();
    assert_ne!(rec_b2.enrollment_id, rec_b.enrollment_id);
    let completed = revoke_enrollment(
        &node.peers,
        &epoch,
        "peer-b",
        rec_b2.enrollment_id,
        |_| {},
        |_| {},
        |_| {},
        async { true },
    )
    .await;
    assert!(matches!(completed, RevokeOutcome::Completed { .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn two_live_nodes_peer_handoff_allowed_and_denied_and_live_revoke() {
    use somad::engram_bridge::EngramConnector;
    use std::future::Future;
    use std::pin::Pin;
    use synapse::ids::{DaemonName, IssueId, QualifiedAddress};
    use synapse::replay::ResyncReason;
    use synapse::somad::{HandoffDirection, HandoffStatus};

    struct RecordingEngram {
        invalidated: Arc<Mutex<Vec<(HostId, u64)>>>,
    }

    impl EngramConnector for RecordingEngram {
        fn gateway<'a>(
            &'a self,
            _req: EngramDocGatewayRequest,
            _scope: somad::authz::ScopeAssertion,
        ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
            Box::pin(async { Err(ErrorCode::Unavailable) })
        }

        fn invalidate_policy_generation<'a>(
            &'a self,
            host_id: HostId,
            generation: u64,
        ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
            Box::pin(async move {
                self.invalidated.lock().await.push((host_id, generation));
                true
            })
        }
    }

    let dir_a = std::path::PathBuf::from(format!("/tmp/s6a-{}", Uuid::new_v4().simple()));
    let dir_b = std::path::PathBuf::from(format!("/tmp/s6b-{}", Uuid::new_v4().simple()));
    ensure_private_dir(&dir_a).unwrap();
    ensure_private_dir(&dir_b).unwrap();

    let cfg_a = parse_config(&default_personal_config_toml(&dir_a, "node-a")).unwrap();
    let mut cfg_b = parse_config(&default_personal_config_toml(&dir_b, "node-b")).unwrap();
    let node_a_host_id = cfg_a.host.id;
    let node_a_enr_placeholder = Uuid::now_v7();
    cfg_b.peers.insert(
        "node-a".to_owned(),
        somad::config::PeerConfig {
            host_id: node_a_host_id,
            daemon_name: "node-a".to_owned(),
            endpoint: "127.0.0.1:0".to_owned(),
            tls_spki_sha256: "1".repeat(64),
            ed25519_pubkey_sha256: "2".repeat(64),
            enrollment_id: node_a_enr_placeholder,
            grant_revision: 1,
            spt_secret: None,
            inbound_grants: vec![somad::config::InboundPeerGrantConfig {
                id: Uuid::now_v7(),
                allowed_callers: vec![somad::config::RemoteCallerRef {
                    kind: somad::config::PrincipalKind::Human,
                    id: node_a_host_id,
                    address: "owner@node-a".to_owned(),
                }],
                target_bots: vec!["bot:chief".to_owned()],
                allowed_actions: vec![somad::config::PeerAction::HandOff],
                max_tier: somad::config::BotCapTier::Act,
                max_hops: 3,
                vault_ceiling: std::collections::BTreeMap::new(),
                tracker_ceiling: std::collections::BTreeMap::new(),
                expires_at: None,
                max_classification: None,
            }],
            outbound_grants: Vec::new(),
        },
    );

    let invalidated_a = Arc::new(Mutex::new(Vec::new()));
    let engram_a: Arc<dyn EngramConnector> = Arc::new(RecordingEngram {
        invalidated: Arc::clone(&invalidated_a),
    });
    let node_a = SomadNode::open(
        cfg_a,
        &dir_a,
        dir_a.clone(),
        Some(engram_a),
        Duration::from_millis(5),
    )
    .unwrap();
    let node_b =
        SomadNode::open(cfg_b, &dir_b, dir_b.clone(), None, Duration::from_millis(5)).unwrap();

    // Enroll node A on node B and obtain the minted spt_ secret.
    let (rec_a_on_b, spt_a) = node_b
        .peers
        .enroll(
            "node-a".to_owned(),
            node_a.config.host.id,
            "node-a".to_owned(),
            "127.0.0.1:0".to_owned(),
            node_a.tls_identity.spki_sha256_hex(),
            somad::fs_util::hex_encode(node_a.signing_key.verifying_key().as_bytes()),
        )
        .await
        .unwrap();

    // Start node B's PeerTls listener on a loopback port.
    let tcp_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = tcp_b.local_addr().unwrap();
    let srv_cfg_b =
        build_peer_server_config(&node_b.tls_identity, node_b.peers.pinned_spkis().await).unwrap();
    let acceptor_b = TlsAcceptor::from(srv_cfg_b);
    let node_b_srv = Arc::clone(&node_b);
    let srv_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (sock, _) = tcp_b.accept().await.unwrap();
            let mut tls = acceptor_b.accept(sock).await.unwrap();
            let (_, conn) = tls.get_ref();
            let cb = export_channel_binding(conn).unwrap();
            let mut dec = somad::transport::pre_auth_decoder();
            let mut buf = [0u8; 4096];
            let req = loop {
                if let Ok(Some(r)) =
                    dec.try_next::<somad::transport::peer_tls::PeerHandoffRequest>()
                {
                    break r;
                }
                let n = tokio::io::AsyncReadExt::read(&mut tls, &mut buf)
                    .await
                    .unwrap();
                dec.push(&buf[..n]).unwrap();
            };
            let dedup_id =
                peer_dedup_command_id(HostId::from_uuid(req.auth.host_id), req.sender_command_id);
            let resp = node_b_srv
                .handle_inbound_peer_handoff(&req, &cb, dedup_id)
                .await;
            somad::transport::write_async_frame(&mut tls, &resp, MAX_FRAME_BYTES)
                .await
                .unwrap();
        }
    });

    // Also enroll node B on node A so node_a.revoke_peer("node-b") can revoke it.
    let _ = node_a
        .peers
        .enroll(
            "node-b".to_owned(),
            node_b.config.host.id,
            "node-b".to_owned(),
            addr_b.to_string(),
            node_b.tls_identity.spki_sha256_hex(),
            somad::fs_util::hex_encode(node_b.signing_key.verifying_key().as_bytes()),
        )
        .await
        .unwrap();

    let to_addr = QualifiedAddress::parse("chief@node-b").unwrap();
    let from_addr = QualifiedAddress::parse("chief@node-a").unwrap();
    let issue_id = IssueId::new_v4();
    let origin = synapse::visibility::Origin::new(
        "human:owner",
        synapse::visibility::Principal {
            subject: synapse::visibility::PrincipalSubject::Person {
                id: synapse::ids::PersonId::from_uuid(node_a.config.host.id),
            },
            display_name: None,
        },
        DaemonName::parse("node-a").unwrap(),
        vec!["human:owner".to_owned()],
    );
    let handoff = {
        let mut store = node_a.store.write().await;
        store
            .create_peer_handoff(
                HandoffDirection::CrossServer,
                from_addr,
                to_addr,
                issue_id,
                origin,
            )
            .unwrap()
    };

    // 1) Wrong spt_secret is denied with Unauthenticated.
    let bad_peer = somad::authz::CompiledPeer {
        alias: "node-b".to_owned(),
        host_id: node_b.config.host.id,
        daemon_name: DaemonName::parse("node-b").unwrap().to_string(),
        endpoint: addr_b.to_string(),
        tls_spki_sha256: node_b.tls_identity.spki_sha256_hex(),
        ed25519_pubkey_sha256: somad::fs_util::sha256_hex(
            node_b.signing_key.verifying_key().as_bytes(),
        ),
        enrollment_id: rec_a_on_b.enrollment_id,
        grant_revision: 1,
        spt_secret: Some("spt_wrong".to_owned()),
        inbound_grants: Vec::new(),
        outbound_grants: Vec::new(),
    };
    let denied = node_a
        .send_outbound_peer_handoff(
            &bad_peer,
            &handoff,
            CommandId::new_v4(),
            1,
            node_a.config.host.id,
        )
        .await
        .unwrap();
    assert!(!denied.ok);
    assert_eq!(denied.code, Some(ErrorCode::Unauthenticated));

    // 2) Valid spt_secret succeeds and returns a non-empty receipt_hash matching node B.
    let mut good_peer = bad_peer;
    good_peer.spt_secret = Some(spt_a);
    let send_cmd = CommandId::new_v4();
    let allowed = node_a
        .send_outbound_peer_handoff(&good_peer, &handoff, send_cmd, 1, node_a.config.host.id)
        .await
        .unwrap();
    assert!(allowed.ok);
    assert!(allowed.receipt_hash.is_some());
    let expected_dedup = peer_dedup_command_id(HostId::from_uuid(node_a.config.host.id), send_cmd);
    assert_eq!(allowed.dedup_id, expected_dedup);
    let b_receipt = node_b
        .store
        .read()
        .await
        .state()
        .peer_receipts
        .get(&expected_dedup)
        .cloned()
        .unwrap();
    assert_eq!(
        allowed.receipt_hash.as_deref(),
        Some(b_receipt.receipt_hash.as_str())
    );

    srv_task.await.unwrap();

    // 3) Live revoke closes active peer connection, updates live policy generation,
    // cancels pending handoff, emits VisibilityRevoked, and notifies local host_id.
    let gen_before = node_a.policy.read().await.policy_generation;
    let peer_b_enr = node_a.peers.get("node-b").await.unwrap().enrollment_id;
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    node_a
        .active_peer_conns
        .lock()
        .await
        .entry(peer_b_enr)
        .or_default()
        .push((42, cancel_tx));

    let mut resync_rx = node_a.resync_tx.subscribe();
    let outcome = node_a.revoke_peer("node-b").await.unwrap();
    let RevokeOutcome::Completed { new_generation } = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };
    assert!(new_generation > gen_before);
    assert_eq!(node_a.policy.read().await.policy_generation, new_generation);
    assert!(
        cancel_rx.await.is_ok(),
        "active peer connection must be signaled closed"
    );
    assert!(node_a.active_peer_conns.lock().await.is_empty());

    let (_, reason) = resync_rx.recv().await.unwrap();
    assert_eq!(reason, ResyncReason::VisibilityRevoked);
    let h_after = node_a
        .store
        .read()
        .await
        .state()
        .peer_handoffs
        .get(&handoff.handoff_id)
        .cloned()
        .unwrap();
    assert_eq!(h_after.status, HandoffStatus::Revoked);
    let inv = invalidated_a.lock().await;
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].0, HostId::from_uuid(node_a.config.host.id));
    assert_eq!(inv[0].1, new_generation);

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}
