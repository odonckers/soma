use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use proptest::prelude::*;
use soma_client::projections::BotInspectorProjection;
use soma_client::{ClientError, ConnectionEvent, HostConnection, HostEndpoint, TransportConfig};
use synapse::envelopes::{ResyncFrame, SnapshotEnvelope, SubscribedAck};
use synapse::framing::{MAX_FRAME_BYTES, MAX_HELLO_BYTES, encode_frame};
use synapse::handshake::{
    Capability, ClientHello, FrameLimits, ServerHello, ServerIdentity, ServiceKind,
    VisibilityGrantSummary, WIRE_MAJOR, negotiate_capabilities,
};
use synapse::ids::{BotId, DaemonName, HostId, LogId, Sequence, SubscriptionId};
use synapse::security_kernel::{
    admit_in_flight_epoch, bump_revocation_fence_epoch, check_and_advance_host_generation,
};
use synapse::somad::{
    BotInspectorSnapshotData, BotRoleWire, DelegationGraph, InspectorCostUsage, InspectorSelection,
    SomadClientFrame, SomadServerFrame, SomadSnapshot, SomadSubscriptionTarget,
};
use synapse::visibility::ConnectionRole;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use uuid::Uuid;

fn unique_unix_path(label: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("sc-prop-{label}-{}-{n}.sock", std::process::id()))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn revocation_fence_trace_never_resurrects_stale_requests(
        ops in prop::collection::vec(0u8..3u8, 1..32),
        host_gens in prop::collection::vec(0u64..16u64, 1..24),
    ) {
        let mut epoch: u64 = 0;
        let mut overflowed = false;
        let mut in_flight: Vec<u64> = Vec::new();
        for op in ops {
            match op {
                0 => in_flight.push(epoch),
                1 => match bump_revocation_fence_epoch(epoch) {
                    Some(next) => epoch = next,
                    None => overflowed = true,
                },
                _ => {
                    if let Some(sent) = in_flight.pop() {
                        let ok = admit_in_flight_epoch(sent, epoch, overflowed);
                        if overflowed || sent < epoch {
                            prop_assert!(!ok);
                        } else {
                            prop_assert!(ok);
                        }
                    }
                }
            }
        }

        let mut known: Option<u64> = None;
        for g in host_gens {
            match check_and_advance_host_generation(known, g) {
                Some(next) => {
                    if let Some(prev) = known {
                        prop_assert!(g >= prev);
                        prop_assert!(next >= prev);
                    }
                    known = Some(next);
                }
                None => {
                    prop_assert!(known.is_some_and(|prev| g < prev));
                }
            }
        }
    }

    #[test]
    fn bot_inspector_projection_drops_stale_selection_generations(
        gens in prop::collection::vec(0u64..16u64, 1..24),
    ) {
        let mut proj = BotInspectorProjection::default();
        let profile_id = Uuid::new_v4();
        let host_id = HostId::new_v4();
        let bot_id = BotId::new_v4();
        for g in gens {
            let prev = proj.active_selection_generation;
            let snap = BotInspectorSnapshotData {
                profile_id,
                target_host_id: host_id,
                bot_id,
                bot_role: BotRoleWire::Worker,
                direct_chat_allowed: true,
                selection_generation: g,
                selection: InspectorSelection::MainThread { thread_id: None },
                main_thread_binding: None,
                active_run_id: None,
                cost_usage: InspectorCostUsage {
                    cost_status: synapse::somad::CostStatusWire::Unreported,
                    amount_micros: None,
                    input_tokens: 0,
                    output_tokens: 0,
                },
                activity: vec![],
                up_next: vec![],
                active_schedules: vec![],
                delegation_graph: DelegationGraph {
                    can_talk_to: vec![],
                    delegated_by: vec![],
                },
                evaluated_epochs: BTreeMap::new(),
            };
            let applied = proj.apply_snapshot(snap);
            if g < prev {
                prop_assert!(!applied);
                prop_assert_eq!(proj.active_selection_generation, prev);
            } else {
                prop_assert!(applied);
                prop_assert_eq!(proj.active_selection_generation, g);
            }
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pending_subscribe_early_frame_visibility_revoked_does_not_resurrect() {
    let sock = unique_unix_path("revoke-race");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind unix socket");
    let host_id = HostId::new_v4();
    let log_id = LogId::new_v4();
    let stale_sub_id = SubscriptionId(1);
    let fresh_sub_id = SubscriptionId(2);

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .expect("read hello len");
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.expect("read hello");
        let client_hello: ClientHello = serde_json::from_slice(&buf).expect("parse client hello");

        let offered = BTreeSet::from([Capability::SomadCore, Capability::CursorReplay]);
        let hello = ServerHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Somad,
            server: ServerIdentity {
                host_id,
                server_name: DaemonName::parse("race-host").expect("name"),
                instance_id: "inst-1".to_owned(),
            },
            log_id,
            high_water: Some(Sequence(1)),
            role: ConnectionRole::Operator,
            visibility: VisibilityGrantSummary {
                principal_id: "person:owen".to_owned(),
                mounted_docs: true,
                allowed_minds: BTreeSet::new(),
            },
            capabilities: negotiate_capabilities(&client_hello.requested_capabilities, &offered),
            limits: FrameLimits {
                max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
                heartbeat_ms: 15_000,
            },
            paired: None,
        };
        let hello_frame = SomadServerFrame::Hello(hello);
        let hello_bytes = encode_frame(&hello_frame, MAX_HELLO_BYTES).expect("encode hello");
        stream.write_all(&hello_bytes).await.expect("write hello");

        // Read initial Subscribe (req_1).
        stream
            .read_exact(&mut len_buf)
            .await
            .expect("read sub1 len");
        let sub1_len = u32::from_be_bytes(len_buf) as usize;
        let mut sub1_buf = vec![0u8; sub1_len];
        stream.read_exact(&mut sub1_buf).await.expect("read sub1");
        let SomadClientFrame::Subscribe(req1) =
            serde_json::from_slice(&sub1_buf).expect("parse sub1")
        else {
            panic!("expected Subscribe");
        };

        // Send pre-revocation Snapshot for stale_sub_id BEFORE Subscribed ack (buffers in early_frames).
        let stale_snap = SomadServerFrame::Snapshot(SnapshotEnvelope {
            subscription_id: stale_sub_id,
            at_sequence: Some(Sequence(1)),
            body: SomadSnapshot::Directory {
                hosts: vec![],
                bots: vec![],
            },
        });
        stream
            .write_all(&encode_frame(&stale_snap, MAX_FRAME_BYTES).expect("enc stale snap"))
            .await
            .expect("write stale snap");

        // Send VisibilityRevoked before req_1 is acknowledged.
        let resync = SomadServerFrame::Resync(ResyncFrame {
            subscription_id: stale_sub_id,
            reason: synapse::replay::ResyncReason::VisibilityRevoked,
            high_water: Some(Sequence(2)),
        });
        stream
            .write_all(&encode_frame(&resync, MAX_FRAME_BYTES).expect("enc resync"))
            .await
            .expect("write resync");

        // Send stale Subscribed ack for req_1.
        let stale_ack = SomadServerFrame::Subscribed {
            id: req1.id,
            ack: SubscribedAck {
                subscription_id: stale_sub_id,
                resumed: false,
            },
        };
        stream
            .write_all(&encode_frame(&stale_ack, MAX_FRAME_BYTES).expect("enc stale ack"))
            .await
            .expect("write stale ack");

        // Expect client to send a post-revocation Subscribe (req_2) and Unsubscribe for stale_sub_id.
        let mut saw_resub = false;
        let mut saw_retire_stale = false;
        for _ in 0..4 {
            let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(500), stream.read_exact(&mut len_buf))
                    .await
            else {
                break;
            };
            let n = u32::from_be_bytes(len_buf) as usize;
            let mut b = vec![0u8; n];
            stream.read_exact(&mut b).await.expect("read followup");
            match serde_json::from_slice::<SomadClientFrame>(&b).expect("parse followup") {
                SomadClientFrame::Subscribe(req2) if req2.id != req1.id => {
                    saw_resub = true;
                    let ack2 = SomadServerFrame::Subscribed {
                        id: req2.id,
                        ack: SubscribedAck {
                            subscription_id: fresh_sub_id,
                            resumed: false,
                        },
                    };
                    stream
                        .write_all(&encode_frame(&ack2, MAX_FRAME_BYTES).expect("enc ack2"))
                        .await
                        .expect("write ack2");
                }
                SomadClientFrame::Unsubscribe {
                    subscription_id, ..
                } if subscription_id == stale_sub_id => {
                    saw_retire_stale = true;
                }
                _ => {}
            }
            if saw_resub && saw_retire_stale {
                break;
            }
        }
        assert!(
            saw_resub,
            "client must issue fresh post-revocation Subscribe"
        );
        assert!(saw_retire_stale, "client must retire stale Subscribed ack");
    });

    let conn = HostConnection::connect(HostEndpoint::new(
        "race",
        TransportConfig::Unix { path: sock.clone() },
    ))
    .await
    .expect("connect");
    let mut events = conn.subscribe_events();
    let res = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 4)
        .await;
    assert!(
        matches!(res, Err(ClientError::RevocationFenced)),
        "expected initial subscribe to fail closed with RevocationFenced, got {res:?}"
    );
    assert!(conn.client_fence_epoch() >= 1);

    server.await.expect("server task panicked");

    // Ensure the pre-revocation snapshot for stale_sub_id was never emitted.
    while let Ok(evt) = events.try_recv() {
        if let ConnectionEvent::Snapshot {
            subscription_id, ..
        } = evt
        {
            assert_ne!(
                subscription_id, stale_sub_id,
                "pre-revocation snapshot resurrected across VisibilityRevoked!"
            );
        }
    }

    let _ = std::fs::remove_file(&sock);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn revoked_late_snapshot_never_reaches_event_consumers() {
    let sock = unique_unix_path("late-revoked");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind unix socket");
    let host_id = HostId::new_v4();
    let log_id = LogId::new_v4();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .expect("read hello len");
        let mut buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        stream.read_exact(&mut buf).await.expect("read hello");
        let client_hello: ClientHello = serde_json::from_slice(&buf).expect("parse hello");
        let offered = BTreeSet::from([Capability::SomadCore, Capability::CursorReplay]);
        let hello = ServerHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Somad,
            server: ServerIdentity {
                host_id,
                server_name: DaemonName::parse("race-host").expect("name"),
                instance_id: "inst-1".to_owned(),
            },
            log_id,
            high_water: Some(Sequence(1)),
            role: ConnectionRole::Operator,
            visibility: VisibilityGrantSummary {
                principal_id: "person:owen".to_owned(),
                mounted_docs: true,
                allowed_minds: BTreeSet::new(),
            },
            capabilities: negotiate_capabilities(&client_hello.requested_capabilities, &offered),
            limits: FrameLimits {
                max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
                heartbeat_ms: 15_000,
            },
            paired: None,
        };
        stream
            .write_all(&encode_frame(&SomadServerFrame::Hello(hello), MAX_HELLO_BYTES).unwrap())
            .await
            .unwrap();

        // Read sub 1 and ack with SubscriptionId(1).
        stream.read_exact(&mut len_buf).await.unwrap();
        let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        stream.read_exact(&mut b).await.unwrap();
        let SomadClientFrame::Subscribe(req1) = serde_json::from_slice(&b).unwrap() else {
            panic!("expected Subscribe");
        };
        let ack1 = SomadServerFrame::Subscribed {
            id: req1.id,
            ack: SubscribedAck {
                subscription_id: SubscriptionId(1),
                resumed: false,
            },
        };
        stream
            .write_all(&encode_frame(&ack1, MAX_FRAME_BYTES).unwrap())
            .await
            .unwrap();

        // Send VisibilityRevoked(1).
        let resync = SomadServerFrame::Resync(ResyncFrame {
            subscription_id: SubscriptionId(1),
            reason: synapse::replay::ResyncReason::VisibilityRevoked,
            high_water: Some(Sequence(2)),
        });
        stream
            .write_all(&encode_frame(&resync, MAX_FRAME_BYTES).unwrap())
            .await
            .unwrap();

        // Read replacement Subscribe and ack with SubscriptionId(3).
        let mut req2_id = None;
        for _ in 0..4 {
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut f = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut f).await.unwrap();
            if let SomadClientFrame::Subscribe(r) = serde_json::from_slice(&f).unwrap() {
                req2_id = Some(r.id);
                break;
            }
        }
        let ack2 = SomadServerFrame::Subscribed {
            id: req2_id.expect("expected replacement Subscribe"),
            ack: SubscribedAck {
                subscription_id: SubscriptionId(3),
                resumed: false,
            },
        };
        stream
            .write_all(&encode_frame(&ack2, MAX_FRAME_BYTES).unwrap())
            .await
            .unwrap();

        // Deliver a late Snapshot for revoked SubscriptionId(1), followed by a fresh Snapshot for 3.
        let late = SomadServerFrame::Snapshot(SnapshotEnvelope {
            subscription_id: SubscriptionId(1),
            at_sequence: Some(Sequence(42)),
            body: SomadSnapshot::Directory {
                hosts: vec![],
                bots: vec![],
            },
        });
        let fresh = SomadServerFrame::Snapshot(SnapshotEnvelope {
            subscription_id: SubscriptionId(3),
            at_sequence: Some(Sequence(43)),
            body: SomadSnapshot::Directory {
                hosts: vec![],
                bots: vec![],
            },
        });
        stream
            .write_all(&encode_frame(&late, MAX_FRAME_BYTES).unwrap())
            .await
            .unwrap();
        stream
            .write_all(&encode_frame(&fresh, MAX_FRAME_BYTES).unwrap())
            .await
            .unwrap();
        let _ = done_rx.await;
    });

    let conn = HostConnection::connect(HostEndpoint::new(
        "late-revoked",
        TransportConfig::Unix { path: sock.clone() },
    ))
    .await
    .expect("connect");
    let mut events = conn.subscribe_events();
    let _handle = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 4)
        .await
        .expect("initial subscribe");

    let mut saw_fresh = false;
    while !saw_fresh {
        let evt = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("timed out waiting for fresh snapshot")
            .expect("events channel closed");
        if let ConnectionEvent::Snapshot {
            subscription_id,
            at_sequence,
            ..
        } = evt
        {
            assert_ne!(
                subscription_id,
                SubscriptionId(1),
                "revoked snapshot for SubscriptionId(1) leaked to event consumer!"
            );
            if subscription_id == SubscriptionId(3) && at_sequence == Some(Sequence(43)) {
                saw_fresh = true;
            }
        }
    }
    let _ = done_tx.send(());
    server.await.expect("server task panicked");
    let _ = std::fs::remove_file(&sock);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stale_ack_after_behind_and_visibility_revoked_preserves_replacement() {
    for stale_first in [true, false] {
        let sock = unique_unix_path(if stale_first {
            "stale-first"
        } else {
            "fresh-first"
        });
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix socket");
        let host_id = HostId::new_v4();
        let log_id = LogId::new_v4();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut buf).await.unwrap();
            let client_hello: ClientHello = serde_json::from_slice(&buf).unwrap();
            let offered = BTreeSet::from([Capability::SomadCore, Capability::CursorReplay]);
            let hello = ServerHello {
                wire_version: WIRE_MAJOR,
                protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
                service: ServiceKind::Somad,
                server: ServerIdentity {
                    host_id,
                    server_name: DaemonName::parse("race-host").expect("name"),
                    instance_id: "inst-1".to_owned(),
                },
                log_id,
                high_water: Some(Sequence(1)),
                role: ConnectionRole::Operator,
                visibility: VisibilityGrantSummary {
                    principal_id: "person:owen".to_owned(),
                    mounted_docs: true,
                    allowed_minds: BTreeSet::new(),
                },
                capabilities: negotiate_capabilities(
                    &client_hello.requested_capabilities,
                    &offered,
                ),
                limits: FrameLimits {
                    max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
                    heartbeat_ms: 15_000,
                },
                paired: None,
            };
            stream
                .write_all(&encode_frame(&SomadServerFrame::Hello(hello), MAX_HELLO_BYTES).unwrap())
                .await
                .unwrap();

            // Sub 1 -> SubscriptionId(1).
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut b).await.unwrap();
            let SomadClientFrame::Subscribe(req1) = serde_json::from_slice(&b).unwrap() else {
                panic!("expected Subscribe");
            };
            stream
                .write_all(
                    &encode_frame(
                        &SomadServerFrame::Subscribed {
                            id: req1.id,
                            ack: SubscribedAck {
                                subscription_id: SubscriptionId(1),
                                resumed: false,
                            },
                        },
                        MAX_FRAME_BYTES,
                    )
                    .unwrap(),
                )
                .await
                .unwrap();

            // Trigger Behind(1) so client sends req_2 (pre-revocation resync).
            stream
                .write_all(
                    &encode_frame(
                        &SomadServerFrame::Resync(ResyncFrame {
                            subscription_id: SubscriptionId(1),
                            reason: synapse::replay::ResyncReason::Behind,
                            high_water: Some(Sequence(2)),
                        }),
                        MAX_FRAME_BYTES,
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            let mut req2_id = None;
            for _ in 0..4 {
                stream.read_exact(&mut len_buf).await.unwrap();
                let mut f = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut f).await.unwrap();
                if let SomadClientFrame::Subscribe(r) = serde_json::from_slice(&f).unwrap() {
                    req2_id = Some(r.id);
                    break;
                }
            }
            let req2_id = req2_id.expect("expected Behind resync Subscribe");

            // Trigger VisibilityRevoked(1) while req_2 is pending -> client sends req_3.
            stream
                .write_all(
                    &encode_frame(
                        &SomadServerFrame::Resync(ResyncFrame {
                            subscription_id: SubscriptionId(1),
                            reason: synapse::replay::ResyncReason::VisibilityRevoked,
                            high_water: Some(Sequence(3)),
                        }),
                        MAX_FRAME_BYTES,
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            let mut req3_id = None;
            for _ in 0..4 {
                stream.read_exact(&mut len_buf).await.unwrap();
                let mut f = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut f).await.unwrap();
                if let SomadClientFrame::Subscribe(r) = serde_json::from_slice(&f).unwrap() {
                    req3_id = Some(r.id);
                    break;
                }
            }
            let req3_id = req3_id.expect("expected VisibilityRevoked resync Subscribe");

            let ack_stale = SomadServerFrame::Subscribed {
                id: req2_id,
                ack: SubscribedAck {
                    subscription_id: SubscriptionId(2),
                    resumed: false,
                },
            };
            let ack_fresh = SomadServerFrame::Subscribed {
                id: req3_id,
                ack: SubscribedAck {
                    subscription_id: SubscriptionId(3),
                    resumed: false,
                },
            };
            if stale_first {
                stream
                    .write_all(&encode_frame(&ack_stale, MAX_FRAME_BYTES).unwrap())
                    .await
                    .unwrap();
                stream
                    .write_all(&encode_frame(&ack_fresh, MAX_FRAME_BYTES).unwrap())
                    .await
                    .unwrap();
            } else {
                stream
                    .write_all(&encode_frame(&ack_fresh, MAX_FRAME_BYTES).unwrap())
                    .await
                    .unwrap();
                stream
                    .write_all(&encode_frame(&ack_stale, MAX_FRAME_BYTES).unwrap())
                    .await
                    .unwrap();
            }

            // Verify client unsubscribes stale ID 2 and does NOT unsubscribe fresh ID 3.
            let mut saw_unsub_2 = false;
            while let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(300), stream.read_exact(&mut len_buf))
                    .await
            {
                let mut f = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut f).await.unwrap();
                if let SomadClientFrame::Unsubscribe {
                    subscription_id, ..
                } = serde_json::from_slice(&f).unwrap()
                {
                    assert_ne!(
                        subscription_id,
                        SubscriptionId(3),
                        "stale ack retired replacement SubscriptionId(3) (stale_first={stale_first})"
                    );
                    if subscription_id == SubscriptionId(2) {
                        saw_unsub_2 = true;
                        break;
                    }
                }
            }
            assert!(
                saw_unsub_2,
                "expected Unsubscribe for stale SubscriptionId(2) (stale_first={stale_first})"
            );

            // Send fresh snapshot for SubscriptionId(3).
            stream
                .write_all(
                    &encode_frame(
                        &SomadServerFrame::Snapshot(SnapshotEnvelope {
                            subscription_id: SubscriptionId(3),
                            at_sequence: Some(Sequence(99)),
                            body: SomadSnapshot::Directory {
                                hosts: vec![],
                                bots: vec![],
                            },
                        }),
                        MAX_FRAME_BYTES,
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            let _ = done_rx.await;
        });

        let conn = HostConnection::connect(HostEndpoint::new(
            "ack-order",
            TransportConfig::Unix { path: sock.clone() },
        ))
        .await
        .expect("connect");
        let mut events = conn.subscribe_events();
        let handle = conn
            .subscribe(SomadSubscriptionTarget::Directory, None, 4)
            .await
            .expect("initial subscribe");

        let mut saw_fresh = false;
        while !saw_fresh {
            let evt = tokio::time::timeout(Duration::from_secs(2), events.recv())
                .await
                .expect("timed out waiting for fresh snapshot")
                .expect("events channel closed");
            if let ConnectionEvent::Snapshot {
                subscription_id,
                at_sequence,
                ..
            } = evt
                && subscription_id == SubscriptionId(3)
                && at_sequence == Some(Sequence(99))
            {
                saw_fresh = true;
            }
        }
        assert_eq!(
            handle.current_subscription_id(),
            Some(SubscriptionId(3)),
            "replacement subscription must remain claimed (stale_first={stale_first})"
        );
        let _ = done_tx.send(());
        server.await.expect("server task panicked");
        let _ = std::fs::remove_file(&sock);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn retired_subscription_id_reused_after_reconnect_is_accepted() {
    let sock = unique_unix_path("reconnect-reuse-id");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind unix socket");
    let host_id = HostId::new_v4();
    let log_id = LogId::new_v4();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    #[allow(clippy::items_after_statements)]
    async fn send_hello(stream: &mut tokio::net::UnixStream, host_id: HostId, log_id: LogId) {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let mut buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        stream.read_exact(&mut buf).await.unwrap();
        let client_hello: ClientHello = serde_json::from_slice(&buf).unwrap();
        let offered = BTreeSet::from([Capability::SomadCore, Capability::CursorReplay]);
        let hello = ServerHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Somad,
            server: ServerIdentity {
                host_id,
                server_name: DaemonName::parse("race-host").expect("name"),
                instance_id: "inst-1".to_owned(),
            },
            log_id,
            high_water: Some(Sequence(1)),
            role: ConnectionRole::Operator,
            visibility: VisibilityGrantSummary {
                principal_id: "person:owen".to_owned(),
                mounted_docs: true,
                allowed_minds: BTreeSet::new(),
            },
            capabilities: negotiate_capabilities(&client_hello.requested_capabilities, &offered),
            limits: FrameLimits {
                max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
                heartbeat_ms: 15_000,
            },
            paired: None,
        };
        stream
            .write_all(&encode_frame(&SomadServerFrame::Hello(hello), MAX_HELLO_BYTES).unwrap())
            .await
            .unwrap();
    }

    let server = tokio::spawn(async move {
        // Connection 1: ack ID 1, revoke ID 1, ack replacement ID 2, then drop the socket.
        let (mut s1, _) = listener.accept().await.unwrap();
        send_hello(&mut s1, host_id, log_id).await;
        let mut len_buf = [0u8; 4];
        s1.read_exact(&mut len_buf).await.unwrap();
        let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        s1.read_exact(&mut b).await.unwrap();
        let SomadClientFrame::Subscribe(req1) = serde_json::from_slice(&b).unwrap() else {
            panic!("expected Subscribe on conn 1");
        };
        s1.write_all(
            &encode_frame(
                &SomadServerFrame::Subscribed {
                    id: req1.id,
                    ack: SubscribedAck {
                        subscription_id: SubscriptionId(1),
                        resumed: false,
                    },
                },
                MAX_FRAME_BYTES,
            )
            .unwrap(),
        )
        .await
        .unwrap();
        s1.write_all(
            &encode_frame(
                &SomadServerFrame::Resync(ResyncFrame {
                    subscription_id: SubscriptionId(1),
                    reason: synapse::replay::ResyncReason::VisibilityRevoked,
                    high_water: Some(Sequence(2)),
                }),
                MAX_FRAME_BYTES,
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let mut req2_id = None;
        for _ in 0..4 {
            s1.read_exact(&mut len_buf).await.unwrap();
            let mut f = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            s1.read_exact(&mut f).await.unwrap();
            if let SomadClientFrame::Subscribe(r) = serde_json::from_slice(&f).unwrap() {
                req2_id = Some(r.id);
                break;
            }
        }
        s1.write_all(
            &encode_frame(
                &SomadServerFrame::Subscribed {
                    id: req2_id.expect("expected replacement Subscribe"),
                    ack: SubscribedAck {
                        subscription_id: SubscriptionId(2),
                        resumed: false,
                    },
                },
                MAX_FRAME_BYTES,
            )
            .unwrap(),
        )
        .await
        .unwrap();
        // Send a late snapshot for retired ID 1 on connection 1 before closing.
        s1.write_all(
            &encode_frame(
                &SomadServerFrame::Snapshot(SnapshotEnvelope {
                    subscription_id: SubscriptionId(1),
                    at_sequence: Some(Sequence(7)),
                    body: SomadSnapshot::Directory {
                        hosts: vec![],
                        bots: vec![],
                    },
                }),
                MAX_FRAME_BYTES,
            )
            .unwrap(),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(s1);

        // Connection 2: server restarts SubscriptionId numbering at 1.
        let (mut s2, _) = listener.accept().await.unwrap();
        send_hello(&mut s2, host_id, log_id).await;
        s2.read_exact(&mut len_buf).await.unwrap();
        let mut b2 = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        s2.read_exact(&mut b2).await.unwrap();
        let SomadClientFrame::Subscribe(resub) = serde_json::from_slice(&b2).unwrap() else {
            panic!("expected resubscribe on conn 2");
        };
        s2.write_all(
            &encode_frame(
                &SomadServerFrame::Subscribed {
                    id: resub.id,
                    ack: SubscribedAck {
                        subscription_id: SubscriptionId(1),
                        resumed: false,
                    },
                },
                MAX_FRAME_BYTES,
            )
            .unwrap(),
        )
        .await
        .unwrap();
        s2.write_all(
            &encode_frame(
                &SomadServerFrame::Snapshot(SnapshotEnvelope {
                    subscription_id: SubscriptionId(1),
                    at_sequence: Some(Sequence(43)),
                    body: SomadSnapshot::Directory {
                        hosts: vec![],
                        bots: vec![],
                    },
                }),
                MAX_FRAME_BYTES,
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let _ = done_rx.await;
    });

    let mut endpoint = HostEndpoint::new(
        "reconnect-reuse",
        TransportConfig::Unix { path: sock.clone() },
    );
    endpoint.reconnect.initial_backoff = Duration::from_millis(10);
    endpoint.reconnect.max_backoff = Duration::from_millis(20);
    let conn = HostConnection::connect(endpoint).await.expect("connect");
    let mut events = conn.subscribe_events();
    let handle = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 4)
        .await
        .expect("initial subscribe");

    let mut saw_conn2_snap = false;
    while !saw_conn2_snap {
        let evt = tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .expect("timed out waiting for conn 2 snapshot on reused SubscriptionId(1)")
            .expect("events channel closed");
        if let ConnectionEvent::Snapshot {
            subscription_id,
            at_sequence,
            ..
        } = evt
        {
            assert_ne!(
                at_sequence,
                Some(Sequence(7)),
                "retired snapshot from connection 1 leaked!"
            );
            if subscription_id == SubscriptionId(1) && at_sequence == Some(Sequence(43)) {
                saw_conn2_snap = true;
            }
        }
    }
    assert_eq!(handle.current_subscription_id(), Some(SubscriptionId(1)));
    let _ = done_tx.send(());
    server.await.expect("server task panicked");
    let _ = std::fs::remove_file(&sock);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn visibility_revoked_coalesces_across_multiple_subscriptions() {
    const N: usize = 8;
    for revoke_hw in [Some(Sequence(10)), None] {
        let sock = unique_unix_path(if revoke_hw.is_some() {
            "coalesce-revoke-hw"
        } else {
            "coalesce-revoke-none"
        });
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix socket");
        let host_id = HostId::new_v4();
        let log_id = LogId::new_v4();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut buf).await.unwrap();
            let client_hello: ClientHello = serde_json::from_slice(&buf).unwrap();
            let offered = BTreeSet::from([Capability::SomadCore, Capability::CursorReplay]);
            let hello = ServerHello {
                wire_version: WIRE_MAJOR,
                protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
                service: ServiceKind::Somad,
                server: ServerIdentity {
                    host_id,
                    server_name: DaemonName::parse("race-host").expect("name"),
                    instance_id: "inst-1".to_owned(),
                },
                log_id,
                high_water: revoke_hw,
                role: ConnectionRole::Operator,
                visibility: VisibilityGrantSummary {
                    principal_id: "person:owen".to_owned(),
                    mounted_docs: true,
                    allowed_minds: BTreeSet::new(),
                },
                capabilities: negotiate_capabilities(
                    &client_hello.requested_capabilities,
                    &offered,
                ),
                limits: FrameLimits {
                    max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
                    heartbeat_ms: 15_000,
                },
                paired: None,
            };
            stream
                .write_all(&encode_frame(&SomadServerFrame::Hello(hello), MAX_HELLO_BYTES).unwrap())
                .await
                .unwrap();

            for i in 1..=N {
                stream.read_exact(&mut len_buf).await.unwrap();
                let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut b).await.unwrap();
                let SomadClientFrame::Subscribe(req) = serde_json::from_slice(&b).unwrap() else {
                    panic!("expected Subscribe {i}");
                };
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Subscribed {
                                id: req.id,
                                ack: SubscribedAck {
                                    subscription_id: SubscriptionId(i as u64),
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }

            for i in 1..=N {
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Resync(ResyncFrame {
                                subscription_id: SubscriptionId(i as u64),
                                reason: synapse::replay::ResyncReason::VisibilityRevoked,
                                high_water: revoke_hw,
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }

            let mut repl_reqs = Vec::new();
            let mut retired_repls = 0usize;
            while let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(250), stream.read_exact(&mut len_buf))
                    .await
            {
                let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut b).await.unwrap();
                match serde_json::from_slice::<SomadClientFrame>(&b).unwrap() {
                    SomadClientFrame::Subscribe(req) => repl_reqs.push(req.id),
                    SomadClientFrame::Unsubscribe {
                        subscription_id, ..
                    } if subscription_id.0 > N as u64 => {
                        retired_repls += 1;
                    }
                    _ => {}
                }
            }
            assert_eq!(
                repl_reqs.len(),
                N,
                "expected O(N)={N} replacement Subscribes for hw={revoke_hw:?}, got {}",
                repl_reqs.len()
            );
            assert_eq!(
                retired_repls, 0,
                "expected 0 retired replacements for hw={revoke_hw:?}, got {retired_repls}"
            );

            for (idx, req_id) in repl_reqs.into_iter().enumerate() {
                let sub_id = SubscriptionId((N + 1 + idx) as u64);
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Subscribed {
                                id: req_id,
                                ack: SubscribedAck {
                                    subscription_id: sub_id,
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Snapshot(SnapshotEnvelope {
                                subscription_id: sub_id,
                                at_sequence: Some(Sequence(11 + idx as u64)),
                                body: SomadSnapshot::Directory {
                                    hosts: vec![],
                                    bots: vec![],
                                },
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }
            let _ = done_rx.await;
        });

        let conn = HostConnection::connect(HostEndpoint::new(
            "coalesce-revoke",
            TransportConfig::Unix { path: sock.clone() },
        ))
        .await
        .expect("connect");
        let mut events = conn.subscribe_events();
        let mut handles = Vec::new();
        for _ in 0..N {
            handles.push(
                conn.subscribe(SomadSubscriptionTarget::Directory, None, 4)
                    .await
                    .expect("subscribe"),
            );
        }

        let mut applied_subs = BTreeSet::new();
        while applied_subs.len() < N {
            let evt = tokio::time::timeout(Duration::from_secs(3), events.recv())
                .await
                .expect("timed out waiting for replacement snapshots")
                .expect("events channel closed");
            if let ConnectionEvent::Snapshot {
                subscription_id, ..
            } = evt
                && subscription_id.0 > N as u64
            {
                applied_subs.insert(subscription_id);
            }
        }
        assert_eq!(applied_subs.len(), N);
        let _ = done_tx.send(());
        server.await.expect("server task panicked");
        let _ = std::fs::remove_file(&sock);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn later_visibility_revoked_after_behind_with_same_high_water_fences_pending() {
    let sock = unique_unix_path("later-revoke-same-hw");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind unix socket");
    let host_id = HostId::new_v4();
    let log_id = LogId::new_v4();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let mut buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        stream.read_exact(&mut buf).await.unwrap();
        let client_hello: ClientHello = serde_json::from_slice(&buf).unwrap();
        let offered = BTreeSet::from([Capability::SomadCore, Capability::CursorReplay]);
        let hello = ServerHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Somad,
            server: ServerIdentity {
                host_id,
                server_name: DaemonName::parse("race-host").expect("name"),
                instance_id: "inst-1".to_owned(),
            },
            log_id,
            high_water: Some(Sequence(2)),
            role: ConnectionRole::Operator,
            visibility: VisibilityGrantSummary {
                principal_id: "person:owen".to_owned(),
                mounted_docs: true,
                allowed_minds: BTreeSet::new(),
            },
            capabilities: negotiate_capabilities(&client_hello.requested_capabilities, &offered),
            limits: FrameLimits {
                max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
                heartbeat_ms: 15_000,
            },
            paired: None,
        };
        stream
            .write_all(&encode_frame(&SomadServerFrame::Hello(hello), MAX_HELLO_BYTES).unwrap())
            .await
            .unwrap();

        // Sub 1 -> ID 1.
        stream.read_exact(&mut len_buf).await.unwrap();
        let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        stream.read_exact(&mut b).await.unwrap();
        let SomadClientFrame::Subscribe(req1) = serde_json::from_slice(&b).unwrap() else {
            panic!("expected Subscribe 1");
        };
        stream
            .write_all(
                &encode_frame(
                    &SomadServerFrame::Subscribed {
                        id: req1.id,
                        ack: SubscribedAck {
                            subscription_id: SubscriptionId(1),
                            resumed: false,
                        },
                    },
                    MAX_FRAME_BYTES,
                )
                .unwrap(),
            )
            .await
            .unwrap();

        // First VisibilityRevoked(1) at sequence 2 -> replacement ID 2.
        stream
            .write_all(
                &encode_frame(
                    &SomadServerFrame::Resync(ResyncFrame {
                        subscription_id: SubscriptionId(1),
                        reason: synapse::replay::ResyncReason::VisibilityRevoked,
                        high_water: Some(Sequence(2)),
                    }),
                    MAX_FRAME_BYTES,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let mut req2_id = None;
        for _ in 0..4 {
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut f = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut f).await.unwrap();
            if let SomadClientFrame::Subscribe(r) = serde_json::from_slice(&f).unwrap() {
                req2_id = Some(r.id);
                break;
            }
        }
        stream
            .write_all(
                &encode_frame(
                    &SomadServerFrame::Subscribed {
                        id: req2_id.expect("expected req2"),
                        ack: SubscribedAck {
                            subscription_id: SubscriptionId(2),
                            resumed: false,
                        },
                    },
                    MAX_FRAME_BYTES,
                )
                .unwrap(),
            )
            .await
            .unwrap();

        // Trigger Behind(2) so ID 2 is retired by gap resync (NOT revocation).
        stream
            .write_all(
                &encode_frame(
                    &SomadServerFrame::Resync(ResyncFrame {
                        subscription_id: SubscriptionId(2),
                        reason: synapse::replay::ResyncReason::Behind,
                        high_water: Some(Sequence(2)),
                    }),
                    MAX_FRAME_BYTES,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let mut req3_id = None;
        for _ in 0..4 {
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut f = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut f).await.unwrap();
            if let SomadClientFrame::Subscribe(r) = serde_json::from_slice(&f).unwrap() {
                req3_id = Some(r.id);
                break;
            }
        }
        let req3_id = req3_id.expect("expected Behind resync Subscribe");

        // Second VisibilityRevoked(2) at the SAME high_water=Some(2) while req3 is pending.
        stream
            .write_all(
                &encode_frame(
                    &SomadServerFrame::Resync(ResyncFrame {
                        subscription_id: SubscriptionId(2),
                        reason: synapse::replay::ResyncReason::VisibilityRevoked,
                        high_water: Some(Sequence(2)),
                    }),
                    MAX_FRAME_BYTES,
                )
                .unwrap(),
            )
            .await
            .unwrap();

        // Client MUST issue a fresh post-revocation Subscribe (req4).
        let mut req4_id = None;
        for _ in 0..4 {
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut f = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut f).await.unwrap();
            if let SomadClientFrame::Subscribe(r) = serde_json::from_slice(&f).unwrap() {
                req4_id = Some(r.id);
                break;
            }
        }
        let req4_id = req4_id.expect("expected fresh Subscribe after second VisibilityRevoked");

        // Ack stale req3 as ID 3 + send its snapshot (MUST be rejected/retired).
        stream
            .write_all(
                &encode_frame(
                    &SomadServerFrame::Subscribed {
                        id: req3_id,
                        ack: SubscribedAck {
                            subscription_id: SubscriptionId(3),
                            resumed: false,
                        },
                    },
                    MAX_FRAME_BYTES,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        stream
            .write_all(
                &encode_frame(
                    &SomadServerFrame::Snapshot(SnapshotEnvelope {
                        subscription_id: SubscriptionId(3),
                        at_sequence: Some(Sequence(50)),
                        body: SomadSnapshot::Directory {
                            hosts: vec![],
                            bots: vec![],
                        },
                    }),
                    MAX_FRAME_BYTES,
                )
                .unwrap(),
            )
            .await
            .unwrap();

        // Ack fresh req4 as ID 4 + send its snapshot.
        stream
            .write_all(
                &encode_frame(
                    &SomadServerFrame::Subscribed {
                        id: req4_id,
                        ack: SubscribedAck {
                            subscription_id: SubscriptionId(4),
                            resumed: false,
                        },
                    },
                    MAX_FRAME_BYTES,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        stream
            .write_all(
                &encode_frame(
                    &SomadServerFrame::Snapshot(SnapshotEnvelope {
                        subscription_id: SubscriptionId(4),
                        at_sequence: Some(Sequence(51)),
                        body: SomadSnapshot::Directory {
                            hosts: vec![],
                            bots: vec![],
                        },
                    }),
                    MAX_FRAME_BYTES,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let _ = done_rx.await;
    });

    let conn = HostConnection::connect(HostEndpoint::new(
        "later-revoke-same-hw",
        TransportConfig::Unix { path: sock.clone() },
    ))
    .await
    .expect("connect");
    let mut events = conn.subscribe_events();
    let handle = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 4)
        .await
        .expect("initial subscribe");

    let mut saw_fresh = false;
    while !saw_fresh {
        let evt = tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .expect("timed out waiting for ID 4 snapshot")
            .expect("events channel closed");
        if let ConnectionEvent::Snapshot {
            subscription_id,
            at_sequence,
            ..
        } = evt
        {
            assert_ne!(
                subscription_id,
                SubscriptionId(3),
                "stale Behind resync snapshot for ID 3 leaked past second VisibilityRevoked!"
            );
            if subscription_id == SubscriptionId(4) && at_sequence == Some(Sequence(51)) {
                saw_fresh = true;
            }
        }
    }
    assert_eq!(conn.client_fence_epoch(), 2);
    assert_eq!(handle.current_subscription_id(), Some(SubscriptionId(4)));
    let _ = done_tx.send(());
    server.await.expect("server task panicked");
    let _ = std::fs::remove_file(&sock);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn two_consecutive_visibility_revoked_waves_stay_linear() {
    const N: usize = 8;
    for revoke_hw in [Some(Sequence(10)), None] {
        let sock = unique_unix_path(if revoke_hw.is_some() {
            "two-wave-hw"
        } else {
            "two-wave-none"
        });
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix socket");
        let host_id = HostId::new_v4();
        let log_id = LogId::new_v4();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut buf).await.unwrap();
            let client_hello: ClientHello = serde_json::from_slice(&buf).unwrap();
            let offered = BTreeSet::from([Capability::SomadCore, Capability::CursorReplay]);
            let hello = ServerHello {
                wire_version: WIRE_MAJOR,
                protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
                service: ServiceKind::Somad,
                server: ServerIdentity {
                    host_id,
                    server_name: DaemonName::parse("race-host").expect("name"),
                    instance_id: "inst-1".to_owned(),
                },
                log_id,
                high_water: revoke_hw,
                role: ConnectionRole::Operator,
                visibility: VisibilityGrantSummary {
                    principal_id: "person:owen".to_owned(),
                    mounted_docs: true,
                    allowed_minds: BTreeSet::new(),
                },
                capabilities: negotiate_capabilities(
                    &client_hello.requested_capabilities,
                    &offered,
                ),
                limits: FrameLimits {
                    max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
                    heartbeat_ms: 15_000,
                },
                paired: None,
            };
            stream
                .write_all(&encode_frame(&SomadServerFrame::Hello(hello), MAX_HELLO_BYTES).unwrap())
                .await
                .unwrap();

            for i in 1..=N {
                stream.read_exact(&mut len_buf).await.unwrap();
                let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut b).await.unwrap();
                let SomadClientFrame::Subscribe(req) = serde_json::from_slice(&b).unwrap() else {
                    panic!("expected Subscribe {i}");
                };
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Subscribed {
                                id: req.id,
                                ack: SubscribedAck {
                                    subscription_id: SubscriptionId(i as u64),
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }

            // Two consecutive VisibilityRevoked broadcasts arrive before any replacement ack.
            for i in (1..=N).chain(1..=N) {
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Resync(ResyncFrame {
                                subscription_id: SubscriptionId(i as u64),
                                reason: synapse::replay::ResyncReason::VisibilityRevoked,
                                high_water: revoke_hw,
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }

            let mut repl_reqs = Vec::new();
            while let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(250), stream.read_exact(&mut len_buf))
                    .await
            {
                let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut b).await.unwrap();
                if let SomadClientFrame::Subscribe(req) = serde_json::from_slice(&b).unwrap() {
                    repl_reqs.push(req.id);
                }
            }
            assert_eq!(
                repl_reqs.len(),
                2 * N,
                "expected 2*N={} replacement Subscribes for hw={revoke_hw:?}, got {}",
                2 * N,
                repl_reqs.len()
            );

            // Ack all 2*N requests; only the newest N (wave 2) snapshots may apply.
            for (idx, req_id) in repl_reqs.into_iter().enumerate() {
                let sub_id = SubscriptionId((N + 1 + idx) as u64);
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Subscribed {
                                id: req_id,
                                ack: SubscribedAck {
                                    subscription_id: sub_id,
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Snapshot(SnapshotEnvelope {
                                subscription_id: sub_id,
                                at_sequence: Some(Sequence(100 + idx as u64)),
                                body: SomadSnapshot::Directory {
                                    hosts: vec![],
                                    bots: vec![],
                                },
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }
            let _ = done_rx.await;
        });

        let conn = HostConnection::connect(HostEndpoint::new(
            "two-wave",
            TransportConfig::Unix { path: sock.clone() },
        ))
        .await
        .expect("connect");
        let mut events = conn.subscribe_events();
        let mut handles = Vec::new();
        for _ in 0..N {
            handles.push(
                conn.subscribe(SomadSubscriptionTarget::Directory, None, 4)
                    .await
                    .expect("subscribe"),
            );
        }

        let mut applied_subs = BTreeSet::new();
        while applied_subs.len() < N {
            let evt = tokio::time::timeout(Duration::from_secs(3), events.recv())
                .await
                .expect("timed out waiting for wave-2 snapshots")
                .expect("events channel closed");
            if let ConnectionEvent::Snapshot {
                subscription_id, ..
            } = evt
            {
                assert!(
                    subscription_id.0 > (2 * N) as u64,
                    "stale wave-1 snapshot {subscription_id:?} applied!"
                );
                applied_subs.insert(subscription_id);
            }
        }
        assert_eq!(conn.client_fence_epoch(), 2);
        assert_eq!(applied_subs.len(), N);
        let _ = done_tx.send(());
        server.await.expect("server task panicked");
        let _ = std::fs::remove_file(&sock);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn third_wave_during_unsubscribe_stays_linear() {
    const N: usize = 8;
    for broadcast_before_unsub in [true, false] {
        let sock = unique_unix_path(if broadcast_before_unsub {
            "wave3-before-unsub"
        } else {
            "wave3-after-unsub"
        });
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix socket");
        let host_id = HostId::new_v4();
        let log_id = LogId::new_v4();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut buf).await.unwrap();
            let client_hello: ClientHello = serde_json::from_slice(&buf).unwrap();
            let offered = BTreeSet::from([Capability::SomadCore, Capability::CursorReplay]);
            let hello = ServerHello {
                wire_version: WIRE_MAJOR,
                protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
                service: ServiceKind::Somad,
                server: ServerIdentity {
                    host_id,
                    server_name: DaemonName::parse("race-host").expect("name"),
                    instance_id: "inst-1".to_owned(),
                },
                log_id,
                high_water: Some(Sequence(10)),
                role: ConnectionRole::Operator,
                visibility: VisibilityGrantSummary {
                    principal_id: "person:owen".to_owned(),
                    mounted_docs: true,
                    allowed_minds: BTreeSet::new(),
                },
                capabilities: negotiate_capabilities(
                    &client_hello.requested_capabilities,
                    &offered,
                ),
                limits: FrameLimits {
                    max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).expect("fits u32"),
                    heartbeat_ms: 15_000,
                },
                paired: None,
            };
            stream
                .write_all(&encode_frame(&SomadServerFrame::Hello(hello), MAX_HELLO_BYTES).unwrap())
                .await
                .unwrap();

            // Accept N initial subscriptions (IDs 1..=8).
            for i in 1..=N {
                stream.read_exact(&mut len_buf).await.unwrap();
                let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut b).await.unwrap();
                let SomadClientFrame::Subscribe(req) = serde_json::from_slice(&b).unwrap() else {
                    panic!("expected Subscribe {i}");
                };
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Subscribed {
                                id: req.id,
                                ack: SubscribedAck {
                                    subscription_id: SubscriptionId(i as u64),
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }

            // Send two consecutive VisibilityRevoked broadcasts (1..=8 twice).
            for i in (1..=N).chain(1..=N) {
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Resync(ResyncFrame {
                                subscription_id: SubscriptionId(i as u64),
                                reason: synapse::replay::ResyncReason::VisibilityRevoked,
                                high_water: Some(Sequence(10)),
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }

            // Collect 16 replacement requests and ack them as IDs 9..=24.
            let mut repl_reqs = Vec::new();
            while let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(200), stream.read_exact(&mut len_buf))
                    .await
            {
                let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut b).await.unwrap();
                if let SomadClientFrame::Subscribe(req) = serde_json::from_slice(&b).unwrap() {
                    repl_reqs.push(req.id);
                }
            }
            assert_eq!(repl_reqs.len(), 2 * N);
            for (idx, req_id) in repl_reqs.into_iter().enumerate() {
                let sub_id = SubscriptionId((N + 1 + idx) as u64);
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Subscribed {
                                id: req_id,
                                ack: SubscribedAck {
                                    subscription_id: sub_id,
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }

            if broadcast_before_unsub {
                // Third broadcast hits 9..=24 before server processes unsubscribes for 9..=16.
                for i in (N + 1)..=(3 * N) {
                    stream
                        .write_all(
                            &encode_frame(
                                &SomadServerFrame::Resync(ResyncFrame {
                                    subscription_id: SubscriptionId(i as u64),
                                    reason: synapse::replay::ResyncReason::VisibilityRevoked,
                                    high_water: Some(Sequence(10)),
                                }),
                                MAX_FRAME_BYTES,
                            )
                            .unwrap(),
                        )
                        .await
                        .unwrap();
                }
            } else {
                // Process unsubscribes for 9..=16 first, then broadcast to 17..=24.
                let mut unsubbed = 0usize;
                while unsubbed < N {
                    stream.read_exact(&mut len_buf).await.unwrap();
                    let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                    stream.read_exact(&mut b).await.unwrap();
                    if let SomadClientFrame::Unsubscribe {
                        id,
                        subscription_id,
                    } = serde_json::from_slice(&b).unwrap()
                        && subscription_id.0 > N as u64
                        && subscription_id.0 <= (2 * N) as u64
                    {
                        stream
                            .write_all(
                                &encode_frame(
                                    &SomadServerFrame::Unsubscribed {
                                        id,
                                        ack: synapse::envelopes::UnsubscribedAck {
                                            subscription_id,
                                        },
                                    },
                                    MAX_FRAME_BYTES,
                                )
                                .unwrap(),
                            )
                            .await
                            .unwrap();
                        unsubbed += 1;
                    }
                }
                for i in (2 * N + 1)..=(3 * N) {
                    stream
                        .write_all(
                            &encode_frame(
                                &SomadServerFrame::Resync(ResyncFrame {
                                    subscription_id: SubscriptionId(i as u64),
                                    reason: synapse::replay::ResyncReason::VisibilityRevoked,
                                    high_water: Some(Sequence(10)),
                                }),
                                MAX_FRAME_BYTES,
                            )
                            .unwrap(),
                        )
                        .await
                        .unwrap();
                }
            }

            let mut wave3_reqs = Vec::new();
            while let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(250), stream.read_exact(&mut len_buf))
                    .await
            {
                let mut b = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut b).await.unwrap();
                if let SomadClientFrame::Subscribe(req) = serde_json::from_slice(&b).unwrap() {
                    wave3_reqs.push(req.id);
                }
            }
            assert_eq!(
                wave3_reqs.len(),
                N,
                "expected exactly N={N} wave-3 requests (broadcast_before_unsub={broadcast_before_unsub}), got {}",
                wave3_reqs.len()
            );
            for (idx, req_id) in wave3_reqs.into_iter().enumerate() {
                let sub_id = SubscriptionId((3 * N + 1 + idx) as u64);
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Subscribed {
                                id: req_id,
                                ack: SubscribedAck {
                                    subscription_id: sub_id,
                                    resumed: false,
                                },
                            },
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
                stream
                    .write_all(
                        &encode_frame(
                            &SomadServerFrame::Snapshot(SnapshotEnvelope {
                                subscription_id: sub_id,
                                at_sequence: Some(Sequence(200 + idx as u64)),
                                body: SomadSnapshot::Directory {
                                    hosts: vec![],
                                    bots: vec![],
                                },
                            }),
                            MAX_FRAME_BYTES,
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }
            let _ = done_rx.await;
        });

        let conn = HostConnection::connect(HostEndpoint::new(
            "wave3",
            TransportConfig::Unix { path: sock.clone() },
        ))
        .await
        .expect("connect");
        let mut events = conn.subscribe_events();
        let mut handles = Vec::new();
        for _ in 0..N {
            handles.push(
                conn.subscribe(SomadSubscriptionTarget::Directory, None, 4)
                    .await
                    .expect("subscribe"),
            );
        }

        let mut applied = BTreeSet::new();
        while applied.len() < N {
            let evt = tokio::time::timeout(Duration::from_secs(3), events.recv())
                .await
                .expect("timed out waiting for wave-3 snapshots")
                .expect("events channel closed");
            if let ConnectionEvent::Snapshot {
                subscription_id, ..
            } = evt
                && subscription_id.0 > (3 * N) as u64
            {
                applied.insert(subscription_id);
            }
        }
        assert_eq!(conn.client_fence_epoch(), 3);
        assert_eq!(applied.len(), N);
        let _ = done_tx.send(());
        server.await.expect("server task panicked");
        let _ = std::fs::remove_file(&sock);
    }
}
