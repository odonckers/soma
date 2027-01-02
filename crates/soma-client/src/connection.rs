//! Single-host managed Synapse connection with handshake, heartbeat, reconnect, and cursor resume.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use synapse::envelopes::{PingFrame, PongFrame, RequestEnvelope, SubscribedAck, UnsubscribedAck};
use synapse::error::{ErrorCode, ErrorFrame};
use synapse::framing::{MAX_FRAME_BYTES, MAX_HELLO_BYTES};
use synapse::handshake::{
    ClientAuth, ClientHello, PairedDevice, ServerHello, ServiceKind, WIRE_MAJOR,
    client_pairing_proof, validate_handshake, verify_pairing_proof,
};
use synapse::ids::{CertFingerprint, HostId, RequestId, Sequence, SubscriptionId};
use synapse::replay::{ClientResumeDecision, CursorBinding, ResyncReason, validate_client_resume};
use synapse::somad::{
    SomadClientFrame, SomadEvent, SomadRequest, SomadResponse, SomadServerFrame, SomadSnapshot,
    SomadSubscribeRequest, SomadSubscriptionTarget, TurnDeltaFrame,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tokio::time::sleep;

use crate::config::{ClientAuthConfig, HostEndpoint, TransportConfig};
use crate::error::ClientError;
use crate::framing::{FrameReader, FrameWriter};
use crate::projections::{ProjectionState, ProjectionStep, SubscriptionProjection};
use crate::tls::{CapturedCertDigest, build_tls_connector};

/// Current lifecycle state of a [`HostConnection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Connecting,
    Connected(Box<ServerHello>),
    Reconnecting { attempt: usize, last_error: String },
    Closed,
}

/// Live events emitted on a connection's broadcast stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionEvent {
    Connected(ServerHello),
    Paired(PairedDevice),
    Reconnecting {
        attempt: usize,
        last_error: String,
    },
    Closed,
    /// Server identity, TLS fingerprint, log ID, role, or principal changed on reconnect.
    /// Clients MUST discard all cached state, cursors, presence, and pending writes.
    StateReset {
        previous_host_id: HostId,
        new_host_id: HostId,
    },
    Snapshot {
        subscription_id: SubscriptionId,
        at_sequence: Option<Sequence>,
        snapshot: SomadSnapshot,
    },
    Event {
        subscription_id: SubscriptionId,
        previous: Option<Sequence>,
        sequence: Sequence,
        event: SomadEvent,
    },
    TurnDelta(TurnDeltaFrame),
    Resync {
        subscription_id: SubscriptionId,
        reason: ResyncReason,
        high_water: Option<Sequence>,
    },
    /// A subscription or automatic resubscription was rejected by the server.
    SubscriptionError {
        subscription_id: Option<SubscriptionId>,
        error: ErrorFrame,
    },
}

/// Handle to an active live subscription backed by an auto-updated [`SubscriptionProjection`].
#[derive(Debug, Clone)]
pub struct SubscriptionHandle {
    conn: HostConnection,
    local_key: u64,
    initial_sub_id: SubscriptionId,
    current_sub_id: Arc<Mutex<Option<SubscriptionId>>>,
    resumed: bool,
    projection: Arc<Mutex<SubscriptionProjection>>,
}

impl SubscriptionHandle {
    /// Current server-assigned subscription ID, or the initial ID if currently disconnected.
    pub fn subscription_id(&self) -> SubscriptionId {
        self.current_subscription_id()
            .unwrap_or(self.initial_sub_id)
    }

    /// Current active server-assigned subscription ID (`None` while disconnected/invalidated).
    pub fn current_subscription_id(&self) -> Option<SubscriptionId> {
        *self
            .current_sub_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the initial subscribe resumed from the supplied cursor.
    pub fn resumed(&self) -> bool {
        self.resumed
    }

    /// Returns a cloned snapshot of the current typed projection state.
    pub fn state(&self) -> ProjectionState {
        self.projection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state()
            .clone()
    }

    /// Returns the last durably applied sequence cursor.
    pub fn last_applied(&self) -> Option<Sequence> {
        self.projection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_applied()
    }

    /// Grants ephemeral `TurnDelta` credits to the currently active subscription ID.
    pub fn grant_credits(&self, credits: u32) -> Result<(), ClientError> {
        let sub_id = self
            .current_subscription_id()
            .ok_or(ClientError::Disconnected)?;
        self.conn.grant_credits(sub_id, credits)
    }

    /// Closes this subscription on the server and removes it from reconnect tracking.
    pub async fn unsubscribe(&self) -> Result<UnsubscribedAck, ClientError> {
        self.conn.unsubscribe_local(self.local_key).await
    }
}

struct PendingSubscribe {
    local_key: u64,
    sent_epoch: u64,
    tx: Option<oneshot::Sender<Result<(SubscriptionId, bool), ClientError>>>,
    abandoned: bool,
    retire_tx: Option<oneshot::Sender<Result<UnsubscribedAck, ClientError>>>,
}

struct SavedSubscription {
    target: SomadSubscriptionTarget,
    initial_credits: u32,
    cursor: Option<CursorBinding>,
    current_sub_id: Arc<Mutex<Option<SubscriptionId>>>,
    projection: Arc<Mutex<SubscriptionProjection>>,
    resync_in_flight: bool,
    claimed: bool,
}

struct SubscribeGuard {
    inner: Arc<ConnectionInner>,
    local_key: u64,
    req_id: RequestId,
    armed: bool,
}

impl Drop for SubscribeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(pending) = self
            .inner
            .pending_subscribes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&self.req_id)
        {
            pending.abandoned = true;
            pending.tx = None;
        }
        let sub_id = self
            .inner
            .saved_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.local_key)
            .and_then(|sub| {
                sub.current_sub_id
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
            });
        if let Some(id) = sub_id {
            self.inner
                .active_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
            self.inner
                .early_frames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
            self.inner
                .send_internal_frame(SomadClientFrame::Unsubscribe {
                    id: self.inner.next_request_id(),
                    subscription_id: id,
                });
        }
    }
}

struct ActiveSubscription {
    local_key: u64,
}

enum EarlySubFrame {
    Snapshot {
        at_sequence: Option<Sequence>,
        snapshot: SomadSnapshot,
    },
    Event {
        previous: Option<Sequence>,
        sequence: Sequence,
        event: SomadEvent,
    },
    TurnDelta(TurnDeltaFrame),
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

type BoxedStream = Box<dyn AsyncStream>;

struct HandshakeOutcome {
    hello: ServerHello,
    peer_tls_fingerprint: Option<CertFingerprint>,
    reader: FrameReader<tokio::io::ReadHalf<BoxedStream>>,
    writer: FrameWriter<tokio::io::WriteHalf<BoxedStream>>,
}

type PendingRpcEntry = (u64, oneshot::Sender<Result<SomadResponse, ClientError>>);

pub(crate) struct ConnectionInner {
    endpoint: HostEndpoint,
    state_tx: watch::Sender<ConnectionState>,
    events_tx: broadcast::Sender<ConnectionEvent>,
    outbox: Mutex<Option<mpsc::Sender<SomadClientFrame>>>,
    internal_outbox: Mutex<VecDeque<SomadClientFrame>>,
    internal_notify: Notify,
    pending_rpcs: Mutex<HashMap<RequestId, PendingRpcEntry>>,
    known_policy_generation: Mutex<std::collections::BTreeMap<HostId, u64>>,
    pending_subscribes: Mutex<HashMap<RequestId, PendingSubscribe>>,
    pending_unsubscribes:
        Mutex<HashMap<RequestId, oneshot::Sender<Result<UnsubscribedAck, ClientError>>>>,
    active_subs: Mutex<HashMap<SubscriptionId, ActiveSubscription>>,
    retired_subs: Mutex<std::collections::BTreeSet<SubscriptionId>>,
    revocation_wave_ids: Mutex<std::collections::BTreeSet<SubscriptionId>>,
    revocation_pending_counts: Mutex<HashMap<SubscriptionId, usize>>,
    early_frames: Mutex<HashMap<SubscriptionId, Vec<EarlySubFrame>>>,
    saved_subs: Mutex<HashMap<u64, SavedSubscription>>,
    last_hello: Mutex<Option<(ServerHello, Option<CertFingerprint>)>>,
    next_req_id: AtomicU64,
    next_local_sub_key: AtomicU64,
    next_ping_nonce: AtomicU64,
    conn_epoch: AtomicU64,
    client_fence_epoch: AtomicU64,
    fence_overflowed: AtomicBool,
    closed: AtomicBool,
    shutdown: Notify,
}

impl ConnectionInner {
    fn next_request_id(&self) -> RequestId {
        RequestId(self.next_req_id.fetch_add(1, Ordering::Relaxed))
    }

    fn next_local_sub_key(&self) -> u64 {
        self.next_local_sub_key.fetch_add(1, Ordering::Relaxed)
    }

    fn next_ping_nonce(&self) -> u64 {
        self.next_ping_nonce.fetch_add(1, Ordering::Relaxed)
    }

    fn send_frame(&self, frame: SomadClientFrame) -> Result<(), ClientError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(ClientError::Closed);
        }
        let sender = self
            .outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or(ClientError::Disconnected)?;
        sender
            .try_send(frame)
            .map_err(|_| ClientError::Disconnected)
    }

    fn send_internal_frame(&self, frame: SomadClientFrame) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        self.internal_outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(frame);
        self.internal_notify.notify_one();
    }

    fn fail_pending(&self, err_kind: fn() -> ClientError) {
        let rpcs = std::mem::take(
            &mut *self
                .pending_rpcs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (_, (_, tx)) in rpcs {
            let _ = tx.send(Err(err_kind()));
        }
        let subs = std::mem::take(
            &mut *self
                .pending_subscribes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (_, pending) in subs {
            if let Some(tx) = pending.tx {
                let _ = tx.send(Err(err_kind()));
            }
        }
        let unsubs = std::mem::take(
            &mut *self
                .pending_unsubscribes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (_, tx) in unsubs {
            let _ = tx.send(Err(err_kind()));
        }
        self.active_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.retired_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.revocation_wave_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.revocation_pending_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.early_frames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.internal_outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        {
            let saved = self
                .saved_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Increment conn_epoch under `saved_subs` so claim and replay stay serialized.
            self.conn_epoch.fetch_add(1, Ordering::AcqRel);
            for sub in saved.values() {
                *sub.current_sub_id
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                sub.projection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .quarantine_catalog();
            }
        }
    }

    fn cursor_from_hello(
        hello: &ServerHello,
        peer_tls_fingerprint: Option<&CertFingerprint>,
        sequence: Sequence,
    ) -> CursorBinding {
        CursorBinding {
            service: hello.service,
            host_id: hello.server.host_id,
            tls_fingerprint: peer_tls_fingerprint.cloned(),
            log_id: hello.log_id,
            role: hello.role.clone(),
            principal: hello.visibility.principal_id.clone(),
            sequence,
            profile_id: None,
            workspaces_by_host: std::collections::BTreeMap::new(),
            roster_revision: None,
            policy_generation: None,
        }
    }

    fn check_and_merge_epochs(&self, body: &SomadResponse) -> bool {
        let epochs: Option<&std::collections::BTreeMap<HostId, u64>> = match body {
            SomadResponse::Catalog {
                evaluated_epochs, ..
            }
            | SomadResponse::CatalogEntry {
                evaluated_epochs, ..
            }
            | SomadResponse::Vaults {
                evaluated_epochs, ..
            }
            | SomadResponse::GatewayDocs {
                evaluated_epochs, ..
            }
            | SomadResponse::GatewayMounts {
                evaluated_epochs, ..
            }
            | SomadResponse::Profiles {
                evaluated_epochs, ..
            }
            | SomadResponse::Profile {
                evaluated_epochs, ..
            }
            | SomadResponse::Spaces {
                evaluated_epochs, ..
            }
            | SomadResponse::Favorites {
                evaluated_epochs, ..
            }
            | SomadResponse::RoutingReceipt {
                evaluated_epochs, ..
            } => Some(evaluated_epochs),
            SomadResponse::NodePanel { panel } => Some(&panel.evaluated_epochs),
            SomadResponse::BotAssignedTasks { tasks } => Some(&tasks.evaluated_epochs),
            SomadResponse::TeamAssignments { assignments } => Some(&assignments.evaluated_epochs),
            SomadResponse::BotInspectorSnapshot { snapshot } => Some(&snapshot.evaluated_epochs),
            SomadResponse::BotConfig { config } => Some(&config.evaluated_epochs),
            _ => None,
        };
        let Some(epochs) = epochs else {
            return true;
        };
        let mut known = self
            .known_policy_generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (hid, epoch_gen) in epochs {
            if synapse::security_kernel::check_and_advance_host_generation(
                known.get(hid).copied(),
                *epoch_gen,
            )
            .is_none()
            {
                return false;
            }
        }
        for (hid, epoch_gen) in epochs {
            if let Some(next) = synapse::security_kernel::check_and_advance_host_generation(
                known.get(hid).copied(),
                *epoch_gen,
            ) {
                known.insert(*hid, next);
            }
        }
        true
    }

    fn merge_snapshot_epochs(&self, snapshot: &SomadSnapshot) -> bool {
        if let SomadSnapshot::Catalog { hosts, .. } = snapshot {
            let mut known = self
                .known_policy_generation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for h in hosts {
                if synapse::security_kernel::check_and_advance_host_generation(
                    known.get(&h.host_id).copied(),
                    h.policy_generation,
                )
                .is_none()
                {
                    return false;
                }
            }
            for h in hosts {
                if let Some(next) = synapse::security_kernel::check_and_advance_host_generation(
                    known.get(&h.host_id).copied(),
                    h.policy_generation,
                ) {
                    known.insert(h.host_id, next);
                }
            }
        }
        true
    }

    fn merge_event_epochs(&self, event: &SomadEvent) -> bool {
        let mut known = self
            .known_policy_generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match event {
            SomadEvent::CatalogUpdated {
                host_id,
                policy_generation,
                host,
                ..
            } => {
                if synapse::security_kernel::check_and_advance_host_generation(
                    known.get(host_id).copied(),
                    *policy_generation,
                )
                .is_none()
                {
                    return false;
                }
                if let Some(h) = host
                    && synapse::security_kernel::check_and_advance_host_generation(
                        known.get(&h.host_id).copied(),
                        h.policy_generation,
                    )
                    .is_none()
                {
                    return false;
                }
                if let Some(next) = synapse::security_kernel::check_and_advance_host_generation(
                    known.get(host_id).copied(),
                    *policy_generation,
                ) {
                    known.insert(*host_id, next);
                }
                if let Some(h) = host
                    && let Some(next) = synapse::security_kernel::check_and_advance_host_generation(
                        known.get(&h.host_id).copied(),
                        h.policy_generation,
                    )
                {
                    known.insert(h.host_id, next);
                }
            }
            SomadEvent::CatalogEntryRemoved {
                host_id,
                policy_generation,
                ..
            }
            | SomadEvent::TeamMoved {
                host_id,
                policy_generation,
                ..
            } => {
                let Some(next) = synapse::security_kernel::check_and_advance_host_generation(
                    known.get(host_id).copied(),
                    *policy_generation,
                ) else {
                    return false;
                };
                known.insert(*host_id, next);
            }
            _ => {}
        }
        true
    }

    fn bindings_differ(
        prev: &(ServerHello, Option<CertFingerprint>),
        new_hello: &ServerHello,
        new_tls_fp: Option<&CertFingerprint>,
    ) -> bool {
        let (prev_hello, prev_fp) = prev;
        prev_hello.service != new_hello.service
            || prev_hello.server.host_id != new_hello.server.host_id
            || prev_hello.log_id != new_hello.log_id
            || prev_hello.role != new_hello.role
            || prev_hello.visibility.principal_id != new_hello.visibility.principal_id
            || prev_fp.as_ref() != new_tls_fp
    }

    #[allow(clippy::too_many_lines)]
    fn handle_hello_on_connect(
        &self,
        new_hello: &ServerHello,
        new_tls_fp: Option<&CertFingerprint>,
    ) -> Vec<SomadSubscribeRequest> {
        let mut reset_event = None;
        let prev = self
            .last_hello
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();

        let mut saved = self
            .saved_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut must_discard_all = prev
            .as_ref()
            .is_some_and(|p| Self::bindings_differ(p, new_hello, new_tls_fp));
        if !must_discard_all {
            for sub in saved.values() {
                if let Some(cursor) = &sub.cursor
                    && validate_client_resume(cursor, new_hello, new_tls_fp)
                        == ClientResumeDecision::DiscardAllAndSnapshot
                {
                    must_discard_all = true;
                    break;
                }
            }
        }

        if must_discard_all {
            for sub in saved.values_mut() {
                sub.cursor = None;
                *sub.current_sub_id
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                sub.projection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .reset();
            }
            if let Some((prev_hello, _)) = &prev {
                reset_event = Some(ConnectionEvent::StateReset {
                    previous_host_id: prev_hello.server.host_id,
                    new_host_id: new_hello.server.host_id,
                });
            }
        }

        let mut resubscribes = Vec::with_capacity(saved.len());
        for (&local_key, sub) in saved.iter_mut() {
            if !sub.claimed {
                continue;
            }
            let after = match &sub.cursor {
                Some(cursor) => {
                    let decision = if matches!(sub.target, SomadSubscriptionTarget::Thread { .. }) {
                        let is_group_room = {
                            let proj = sub
                                .projection
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            matches!(
                                proj.state(),
                                ProjectionState::Thread(t) if t.roster.is_some()
                            )
                        };
                        if is_group_room || cursor.roster_revision.is_some() {
                            // Always fetch a fresh authoritative snapshot for GroupRoom threads (#4).
                            ClientResumeDecision::SnapshotOnly
                        } else {
                            validate_client_resume(cursor, new_hello, new_tls_fp)
                        }
                    } else {
                        validate_client_resume(cursor, new_hello, new_tls_fp)
                    };
                    match decision {
                        ClientResumeDecision::Resume => Some(cursor.sequence),
                        ClientResumeDecision::SnapshotOnly
                        | ClientResumeDecision::DiscardAllAndSnapshot => {
                            sub.cursor = None;
                            sub.projection
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .reset();
                            None
                        }
                    }
                }
                None => None,
            };
            let req_id = self.next_request_id();
            let sent_epoch = self.client_fence_epoch.load(Ordering::Acquire);
            self.pending_subscribes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(
                    req_id,
                    PendingSubscribe {
                        local_key,
                        sent_epoch,
                        tx: None,
                        abandoned: false,
                        retire_tx: None,
                    },
                );
            resubscribes.push(SomadSubscribeRequest {
                id: req_id,
                target: sub.target.clone(),
                after,
                initial_credits: sub.initial_credits,
            });
        }
        drop(saved);

        *self
            .last_hello
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((new_hello.clone(), new_tls_fp.cloned()));

        if let Some(evt) = reset_event {
            let _ = self.events_tx.send(evt);
        }

        resubscribes
    }

    #[allow(clippy::too_many_lines)]
    fn handle_server_frame(
        &self,
        frame: SomadServerFrame,
        last_activity: &mut Instant,
    ) -> Result<(), ClientError> {
        *last_activity = Instant::now();
        match frame {
            SomadServerFrame::Hello(hello) => {
                return Err(ClientError::Protocol(format!(
                    "unexpected mid-stream hello from {}",
                    hello.server.server_name.as_str()
                )));
            }
            SomadServerFrame::Response(env) => {
                if let Some((sent_epoch, tx)) = self
                    .pending_rpcs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&env.id)
                {
                    let cur_epoch = self.client_fence_epoch.load(Ordering::Acquire);
                    let overflowed = self.fence_overflowed.load(Ordering::Acquire);
                    if !synapse::security_kernel::admit_in_flight_epoch(
                        sent_epoch, cur_epoch, overflowed,
                    ) || !self.check_and_merge_epochs(&env.body)
                    {
                        let _ = tx.send(Err(ClientError::RevocationFenced));
                    } else {
                        let _ = tx.send(Ok(env.body));
                    }
                }
            }
            SomadServerFrame::Subscribed { id, ack } => {
                self.on_subscribed(id, ack);
            }
            SomadServerFrame::Unsubscribed { id, ack } => {
                self.revocation_wave_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&ack.subscription_id);
                self.revocation_pending_counts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&ack.subscription_id);
                if let Some(active) = self
                    .active_subs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&ack.subscription_id)
                    && let Some(sub) = self
                        .saved_subs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&active.local_key)
                {
                    *sub.current_sub_id
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                }
                if let Some(tx) = self
                    .pending_unsubscribes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id)
                {
                    let _ = tx.send(Ok(ack));
                }
            }
            SomadServerFrame::Snapshot(env) => {
                self.on_snapshot(env.subscription_id, env.at_sequence, env.body);
            }
            SomadServerFrame::Event(env) => {
                self.on_event(env.subscription_id, env.previous, env.sequence, env.body);
            }
            SomadServerFrame::TurnDelta(delta) => {
                self.on_turn_delta(delta);
            }
            SomadServerFrame::RoomPresence(presence) => {
                let subs = self
                    .saved_subs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for sub in subs.values() {
                    if sub.target
                        == (SomadSubscriptionTarget::Thread {
                            thread_id: presence.thread_id,
                        })
                    {
                        sub.projection
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .on_room_presence(&presence);
                    }
                }
            }
            SomadServerFrame::Resync(resync) => {
                self.on_resync(resync.subscription_id, resync.reason, resync.high_water);
            }
            SomadServerFrame::Error(err_frame) => {
                if let Some(req_id) = err_frame.id {
                    if let Some((_sent_epoch, tx)) = self
                        .pending_rpcs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&req_id)
                    {
                        let _ = tx.send(Err(ClientError::Server(err_frame)));
                    } else if let Some(pending) = self
                        .pending_subscribes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&req_id)
                    {
                        self.on_subscribe_error(pending, err_frame);
                    } else if let Some(tx) = self
                        .pending_unsubscribes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&req_id)
                    {
                        let _ = tx.send(Err(ClientError::Server(err_frame)));
                    }
                } else {
                    return Err(ClientError::Server(err_frame));
                }
            }
            SomadServerFrame::Ping(ping) => {
                self.send_internal_frame(SomadClientFrame::Pong(PongFrame { nonce: ping.nonce }));
            }
            SomadServerFrame::Pong(_) => {}
        }
        Ok(())
    }

    fn on_subscribe_error(&self, pending: PendingSubscribe, err_frame: ErrorFrame) {
        if pending.abandoned {
            if let Some(tx) = pending.retire_tx {
                let _ = tx.send(Err(ClientError::Server(err_frame)));
            }
            return;
        }
        if let Some(tx) = pending.tx {
            self.saved_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&pending.local_key);
            let _ = tx.send(Err(ClientError::Server(err_frame)));
            return;
        }
        let prev_sub_id = self
            .saved_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&pending.local_key)
            .and_then(|sub| {
                sub.resync_in_flight = false;
                sub.cursor = None;
                let prev = sub
                    .current_sub_id
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                sub.projection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .reset();
                prev
            });
        let _ = self.events_tx.send(ConnectionEvent::SubscriptionError {
            subscription_id: prev_sub_id,
            error: err_frame,
        });
    }

    fn retire_stale_wire_sub(
        &self,
        sub_id: SubscriptionId,
        retire_tx: Option<oneshot::Sender<Result<UnsubscribedAck, ClientError>>>,
    ) {
        self.active_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&sub_id);
        self.early_frames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&sub_id);
        self.retired_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(sub_id);
        let req_id = self.next_request_id();
        if let Some(tx) = retire_tx {
            self.pending_unsubscribes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(req_id, tx);
        }
        self.send_internal_frame(SomadClientFrame::Unsubscribe {
            id: req_id,
            subscription_id: sub_id,
        });
    }

    fn retire_unclaimed_sub(
        &self,
        local_key: u64,
        sub_id: SubscriptionId,
        retire_tx: Option<oneshot::Sender<Result<UnsubscribedAck, ClientError>>>,
    ) {
        if let Some(sub) = self
            .saved_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&local_key)
        {
            *sub.current_sub_id
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
        self.retire_stale_wire_sub(sub_id, retire_tx);
    }

    #[allow(clippy::too_many_lines)]
    fn on_subscribed(&self, req_id: RequestId, ack: SubscribedAck) {
        let pending = self
            .pending_subscribes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&req_id);
        let Some(pending) = pending else {
            return;
        };
        let cur_epoch = self.client_fence_epoch.load(Ordering::Acquire);
        let overflowed = self.fence_overflowed.load(Ordering::Acquire);
        if pending.abandoned
            || !synapse::security_kernel::admit_in_flight_epoch(
                pending.sent_epoch,
                cur_epoch,
                overflowed,
            )
        {
            if !pending.abandoned
                && let Some(tx) = pending.tx
            {
                let _ = tx.send(Err(ClientError::RevocationFenced));
            }
            if !synapse::security_kernel::admit_in_flight_epoch(
                pending.sent_epoch,
                cur_epoch,
                overflowed,
            ) {
                self.revocation_wave_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(ack.subscription_id);
            }
            self.retire_stale_wire_sub(ack.subscription_id, pending.retire_tx);
            return;
        }
        let has_saved = {
            let mut saved = self
                .saved_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(sub) = saved.get_mut(&pending.local_key) {
                sub.resync_in_flight = false;
                *sub.current_sub_id
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ack.subscription_id);
                sub.projection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .on_subscribed(ack.resumed);
                true
            } else {
                false
            }
        };
        if !has_saved {
            if !synapse::security_kernel::admit_in_flight_epoch(
                pending.sent_epoch,
                cur_epoch,
                overflowed,
            ) {
                self.revocation_wave_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(ack.subscription_id);
            }
            self.retire_stale_wire_sub(ack.subscription_id, pending.retire_tx);
            return;
        }
        self.active_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                ack.subscription_id,
                ActiveSubscription {
                    local_key: pending.local_key,
                },
            );
        let early = self
            .early_frames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&ack.subscription_id);
        if let Some(frames) = early {
            for frame in frames {
                match frame {
                    EarlySubFrame::Snapshot {
                        at_sequence,
                        snapshot,
                    } => self.on_snapshot(ack.subscription_id, at_sequence, snapshot),
                    EarlySubFrame::Event {
                        previous,
                        sequence,
                        event,
                    } => self.on_event(ack.subscription_id, previous, sequence, event),
                    EarlySubFrame::TurnDelta(delta) => self.on_turn_delta(delta),
                }
            }
        }
        if let Some(tx) = pending.tx
            && tx.send(Ok((ack.subscription_id, ack.resumed))).is_err()
        {
            self.retire_unclaimed_sub(pending.local_key, ack.subscription_id, None);
        }
    }

    fn has_active_pending_subscribe(&self) -> bool {
        let cur_epoch = self.client_fence_epoch.load(Ordering::Acquire);
        let overflowed = self.fence_overflowed.load(Ordering::Acquire);
        self.pending_subscribes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .any(|p| {
                !p.abandoned
                    && synapse::security_kernel::admit_in_flight_epoch(
                        p.sent_epoch,
                        cur_epoch,
                        overflowed,
                    )
            })
    }

    fn is_retired_sub(&self, sub_id: SubscriptionId) -> bool {
        self.retired_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&sub_id)
    }

    fn on_snapshot(
        &self,
        sub_id: SubscriptionId,
        at_sequence: Option<Sequence>,
        snapshot: SomadSnapshot,
    ) {
        if self.is_retired_sub(sub_id) {
            return;
        }
        if !self.merge_snapshot_epochs(&snapshot) {
            return;
        }
        let local_key = self
            .active_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&sub_id)
            .map(|a| a.local_key);
        if let Some(key) = local_key {
            let hello_pair = self
                .last_hello
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(sub) = self
                .saved_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_mut(&key)
            {
                sub.projection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .on_snapshot(at_sequence, snapshot.clone());
                sub.cursor = match (at_sequence, hello_pair) {
                    (Some(seq), Some((hello, fp))) => {
                        let mut c = Self::cursor_from_hello(&hello, fp.as_ref(), seq);
                        if let ProjectionState::Thread(t) = sub
                            .projection
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .state()
                        {
                            c.roster_revision = t.roster.as_ref().map(|r| r.roster_revision);
                        }
                        Some(c)
                    }
                    _ => None,
                };
            }
        } else if self.has_active_pending_subscribe() {
            self.early_frames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(sub_id)
                .or_default()
                .push(EarlySubFrame::Snapshot {
                    at_sequence,
                    snapshot,
                });
            return;
        } else {
            return;
        }
        let _ = self.events_tx.send(ConnectionEvent::Snapshot {
            subscription_id: sub_id,
            at_sequence,
            snapshot,
        });
    }

    fn start_gap_resync(
        &self,
        key: u64,
        sub: &mut SavedSubscription,
    ) -> Option<SomadSubscribeRequest> {
        if sub.resync_in_flight {
            return None;
        }
        sub.resync_in_flight = true;
        sub.cursor = None;
        let old_sub_id = sub
            .current_sub_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        sub.projection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reset();
        if let Some(old_id) = old_sub_id {
            self.active_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&old_id);
            self.early_frames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&old_id);
            self.retired_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(old_id);
            self.send_internal_frame(SomadClientFrame::Unsubscribe {
                id: self.next_request_id(),
                subscription_id: old_id,
            });
        }
        let req_id = self.next_request_id();
        let sent_epoch = self.client_fence_epoch.load(Ordering::Acquire);
        self.pending_subscribes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                req_id,
                PendingSubscribe {
                    local_key: key,
                    sent_epoch,
                    tx: None,
                    abandoned: false,
                    retire_tx: None,
                },
            );
        Some(SomadSubscribeRequest {
            id: req_id,
            target: sub.target.clone(),
            after: None,
            initial_credits: sub.initial_credits,
        })
    }

    fn on_event(
        &self,
        sub_id: SubscriptionId,
        previous: Option<Sequence>,
        sequence: Sequence,
        event: SomadEvent,
    ) {
        if self.is_retired_sub(sub_id) {
            return;
        }
        if !self.merge_event_epochs(&event) {
            return;
        }
        let local_key = self
            .active_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&sub_id)
            .map(|a| a.local_key);
        let mut need_resync = None;
        if let Some(key) = local_key {
            let hello_pair = self
                .last_hello
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(sub) = self
                .saved_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_mut(&key)
            {
                let step = sub
                    .projection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .on_event(previous, sequence, &event);
                match step {
                    ProjectionStep::Applied => {
                        if let Some((hello, fp)) = hello_pair {
                            let mut c = Self::cursor_from_hello(&hello, fp.as_ref(), sequence);
                            if let ProjectionState::Thread(t) = sub
                                .projection
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .state()
                            {
                                c.roster_revision = t.roster.as_ref().map(|r| r.roster_revision);
                            }
                            sub.cursor = Some(c);
                        }
                    }
                    ProjectionStep::Duplicate => return,
                    ProjectionStep::GapResyncNeeded => match self.start_gap_resync(key, sub) {
                        Some(req) => need_resync = Some(req),
                        None => return,
                    },
                }
            }
        } else if self.has_active_pending_subscribe() {
            self.early_frames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(sub_id)
                .or_default()
                .push(EarlySubFrame::Event {
                    previous,
                    sequence,
                    event,
                });
            return;
        } else {
            return;
        }
        if let Some(resub) = need_resync {
            self.send_internal_frame(SomadClientFrame::Subscribe(resub));
            return;
        }
        let _ = self.events_tx.send(ConnectionEvent::Event {
            subscription_id: sub_id,
            previous,
            sequence,
            event,
        });
    }

    fn on_turn_delta(&self, delta: TurnDeltaFrame) {
        if self.is_retired_sub(delta.subscription_id) {
            return;
        }
        let local_key = self
            .active_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&delta.subscription_id)
            .map(|a| a.local_key);
        if let Some(key) = local_key
            && let Some(sub) = self
                .saved_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&key)
        {
            sub.projection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .on_turn_delta(&delta);
        } else if self.has_active_pending_subscribe() {
            self.early_frames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(delta.subscription_id)
                .or_default()
                .push(EarlySubFrame::TurnDelta(delta));
            return;
        } else {
            return;
        }
        let _ = self.events_tx.send(ConnectionEvent::TurnDelta(delta));
    }

    #[allow(clippy::too_many_lines)]
    fn on_resync(
        &self,
        sub_id: SubscriptionId,
        reason: ResyncReason,
        high_water: Option<Sequence>,
    ) {
        let mut resubs = Vec::new();
        if reason == ResyncReason::VisibilityRevoked {
            // Coalesce per-subscription VisibilityRevoked fan-out per wave in O(N) even
            // across consecutive reloads before acknowledgements arrive: each wave marks
            // all currently known revocation-wave sibling IDs with one pending fan-out
            // count. IDs retired solely by Behind/TooLarge gap resyncs are never recorded
            // in `revocation_wave_ids`, so a later VisibilityRevoked always fences them.
            let coalesced = {
                let mut counts = self
                    .revocation_pending_counts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(rem) = counts.get_mut(&sub_id) {
                    if *rem > 1 {
                        *rem -= 1;
                    } else {
                        counts.remove(&sub_id);
                    }
                    true
                } else {
                    false
                }
            };
            if coalesced {
                let _ = self.events_tx.send(ConnectionEvent::Resync {
                    subscription_id: sub_id,
                    reason,
                    high_water,
                });
                return;
            }
            let cur_epoch = self.client_fence_epoch.load(Ordering::Acquire);
            let new_epoch = if let Some(next) =
                synapse::security_kernel::bump_revocation_fence_epoch(cur_epoch)
            {
                self.client_fence_epoch.store(next, Ordering::Release);
                next
            } else {
                self.fence_overflowed.store(true, Ordering::Release);
                cur_epoch
            };
            let overflowed = self.fence_overflowed.load(Ordering::Acquire);
            self.early_frames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            {
                let mut pending = self
                    .pending_subscribes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for p in pending.values_mut() {
                    if !synapse::security_kernel::admit_in_flight_epoch(
                        p.sent_epoch,
                        new_epoch,
                        overflowed,
                    ) {
                        p.abandoned = true;
                        if let Some(tx) = p.tx.take() {
                            let _ = tx.send(Err(ClientError::RevocationFenced));
                        }
                    }
                }
            }
            let mut saved = self
                .saved_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let keys: Vec<u64> = saved.keys().copied().collect();
            {
                let mut wave_ids = self
                    .revocation_wave_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for key in &keys {
                    if let Some(sub) = saved.get(key)
                        && let Some(old_id) = *sub
                            .current_sub_id
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                    {
                        wave_ids.insert(old_id);
                    }
                }
                let mut counts = self
                    .revocation_pending_counts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for &sibling in wave_ids.iter() {
                    if sibling != sub_id {
                        *counts.entry(sibling).or_insert(0) += 1;
                    }
                }
            }
            for key in keys {
                if let Some(sub) = saved.get_mut(&key) {
                    sub.resync_in_flight = false;
                    if let Some(req) = self.start_gap_resync(key, sub) {
                        resubs.push(req);
                    }
                }
            }
        } else {
            let local_key = self
                .active_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&sub_id)
                .map(|a| a.local_key);
            if let Some(key) = local_key
                && let Some(sub) = self
                    .saved_subs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_mut(&key)
                && let Some(req) = self.start_gap_resync(key, sub)
            {
                resubs.push(req);
            }
        }
        for req in resubs {
            self.send_internal_frame(SomadClientFrame::Subscribe(req));
        }
        let _ = self.events_tx.send(ConnectionEvent::Resync {
            subscription_id: sub_id,
            reason,
            high_water,
        });
    }
}

/// Managed async connection to a single `somad` host over Unix socket or TCP/TLS.
#[derive(Clone)]
pub struct HostConnection {
    pub(crate) inner: Arc<ConnectionInner>,
}

impl std::fmt::Debug for HostConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostConnection")
            .field("endpoint_key", &self.inner.endpoint.key)
            .field("state", &*self.inner.state_tx.borrow())
            .finish()
    }
}

impl HostConnection {
    /// Connects to `endpoint`, completes the Synapse handshake, and spawns the background loop.
    pub async fn connect(endpoint: HostEndpoint) -> Result<Self, ClientError> {
        let initial = connect_and_handshake(&endpoint).await?;
        let hello = initial.hello.clone();
        let peer_fp = initial.peer_tls_fingerprint.clone();

        let (state_tx, _) = watch::channel(ConnectionState::Connected(Box::new(hello.clone())));
        let (events_tx, _) = broadcast::channel(endpoint.event_buffer.max(16));

        let (out_tx, initial_out_rx) = mpsc::channel(endpoint.outbox_capacity.max(16));
        let inner = Arc::new(ConnectionInner {
            endpoint,
            state_tx,
            events_tx,
            outbox: Mutex::new(Some(out_tx)),
            internal_outbox: Mutex::new(VecDeque::new()),
            internal_notify: Notify::new(),
            pending_rpcs: Mutex::new(HashMap::new()),
            known_policy_generation: Mutex::new(std::collections::BTreeMap::new()),
            pending_subscribes: Mutex::new(HashMap::new()),
            pending_unsubscribes: Mutex::new(HashMap::new()),
            active_subs: Mutex::new(HashMap::new()),
            retired_subs: Mutex::new(std::collections::BTreeSet::new()),
            revocation_wave_ids: Mutex::new(std::collections::BTreeSet::new()),
            revocation_pending_counts: Mutex::new(HashMap::new()),
            early_frames: Mutex::new(HashMap::new()),
            saved_subs: Mutex::new(HashMap::new()),
            last_hello: Mutex::new(Some((hello.clone(), peer_fp))),
            next_req_id: AtomicU64::new(1),
            next_local_sub_key: AtomicU64::new(1),
            next_ping_nonce: AtomicU64::new(1),
            conn_epoch: AtomicU64::new(1),
            client_fence_epoch: AtomicU64::new(0),
            fence_overflowed: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            shutdown: Notify::new(),
        });

        if let Some(paired) = hello.paired.clone() {
            let _ = inner.events_tx.send(ConnectionEvent::Paired(paired));
        }
        let _ = inner.events_tx.send(ConnectionEvent::Connected(hello));

        let task_inner = Arc::clone(&inner);
        tokio::spawn(Box::pin(run_connection_loop(
            task_inner,
            Some((initial, initial_out_rx)),
        )));

        Ok(Self { inner })
    }

    /// Logical endpoint key configured for this connection.
    pub fn endpoint_key(&self) -> &str {
        &self.inner.endpoint.key
    }

    /// Returns the most recent [`ServerHello`] received on this connection.
    pub fn server_hello(&self) -> Option<ServerHello> {
        self.inner
            .last_hello
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|(h, _)| h.clone())
    }

    /// Returns the `HostId` reported by the connected `somad`.
    pub fn host_id(&self) -> Option<HostId> {
        self.server_hello().map(|h| h.server.host_id)
    }

    /// Returns the peer TLS certificate fingerprint, if connected over TLS.
    pub fn peer_tls_fingerprint(&self) -> Option<CertFingerprint> {
        self.inner
            .last_hello
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|(_, fp)| fp.clone())
    }

    /// Subscribes to connection state transitions.
    pub fn watch_state(&self) -> watch::Receiver<ConnectionState> {
        self.inner.state_tx.subscribe()
    }

    /// Subscribes to the live broadcast stream of [`ConnectionEvent`]s.
    pub fn subscribe_events(&self) -> broadcast::Receiver<ConnectionEvent> {
        self.inner.events_tx.subscribe()
    }

    /// Sends a typed [`SomadRequest`] and awaits its correlated [`SomadResponse`].
    pub async fn request(&self, body: SomadRequest) -> Result<SomadResponse, ClientError> {
        let req_id = self.inner.next_request_id();
        let sent_epoch = self.inner.client_fence_epoch.load(Ordering::Acquire);
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending_rpcs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(req_id, (sent_epoch, tx));

        if let Err(err) = self
            .inner
            .send_frame(SomadClientFrame::Request(RequestEnvelope {
                id: req_id,
                body,
            }))
        {
            self.inner
                .pending_rpcs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&req_id);
            return Err(err);
        }

        let timeout = self.inner.endpoint.request_timeout;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ClientError::Disconnected),
            Err(_) => {
                self.inner
                    .pending_rpcs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&req_id);
                Err(ClientError::Timeout)
            }
        }
    }

    /// Opens a live event-sourced subscription backed by an auto-updating projection.
    ///
    /// Because a fresh subscription has no baseline projection yet, `after` is
    /// sent as `None` on the wire when a snapshot is required so quiet streams
    /// still establish an authoritative baseline state.
    pub async fn subscribe(
        &self,
        target: SomadSubscriptionTarget,
        after: Option<Sequence>,
        initial_credits: u32,
    ) -> Result<SubscriptionHandle, ClientError> {
        let local_key = self.inner.next_local_sub_key();
        let req_id = self.inner.next_request_id();
        let expected_epoch = self.inner.conn_epoch.load(Ordering::Acquire);
        // Always start from an authoritative snapshot when no baseline projection is supplied.
        let _ = after;
        let projection = Arc::new(Mutex::new(SubscriptionProjection::with_cursor(None)));
        let current_sub_id = Arc::new(Mutex::new(None));

        self.inner
            .saved_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                local_key,
                SavedSubscription {
                    target: target.clone(),
                    initial_credits,
                    cursor: None,
                    current_sub_id: Arc::clone(&current_sub_id),
                    projection: Arc::clone(&projection),
                    resync_in_flight: false,
                    claimed: false,
                },
            );

        let mut guard = SubscribeGuard {
            inner: Arc::clone(&self.inner),
            local_key,
            req_id,
            armed: true,
        };

        let (tx, rx) = oneshot::channel();
        let sent_epoch = self.inner.client_fence_epoch.load(Ordering::Acquire);
        self.inner
            .pending_subscribes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                req_id,
                PendingSubscribe {
                    local_key,
                    sent_epoch,
                    tx: Some(tx),
                    abandoned: false,
                    retire_tx: None,
                },
            );

        let frame = SomadClientFrame::Subscribe(SomadSubscribeRequest {
            id: req_id,
            target,
            after: None,
            initial_credits,
        });
        if let Err(err) = self.inner.send_frame(frame) {
            self.inner
                .pending_subscribes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&req_id);
            return Err(err);
        }

        let timeout = self.inner.endpoint.request_timeout;
        let (sub_id, resumed) = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(pair))) => pair,
            Ok(Ok(Err(err))) => return Err(err),
            Ok(Err(_)) => return Err(ClientError::Disconnected),
            Err(_) => return Err(ClientError::Timeout),
        };

        let still_active = {
            let mut saved = self
                .inner
                .saved_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.inner.conn_epoch.load(Ordering::Acquire) == expected_epoch
                && let Some(sub) = saved.get_mut(&local_key)
            {
                sub.claimed = true;
                true
            } else {
                false
            }
        };
        if !still_active {
            return Err(ClientError::Disconnected);
        }
        guard.armed = false;

        Ok(SubscriptionHandle {
            conn: self.clone(),
            local_key,
            initial_sub_id: sub_id,
            current_sub_id,
            resumed,
            projection,
        })
    }

    /// Grants ephemeral `TurnDelta` credits to an active subscription.
    pub fn grant_credits(
        &self,
        subscription_id: SubscriptionId,
        credits: u32,
    ) -> Result<(), ClientError> {
        self.inner.send_frame(SomadClientFrame::GrantCredits {
            subscription_id,
            credits,
        })
    }

    /// Unsubscribes a server-assigned subscription ID.
    ///
    /// Saved state and shared handle IDs are removed only after the server
    /// acknowledges `Unsubscribed`, so rejected calls can be retried cleanly.
    pub async fn unsubscribe(
        &self,
        subscription_id: SubscriptionId,
    ) -> Result<UnsubscribedAck, ClientError> {
        let req_id = self.inner.next_request_id();
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending_unsubscribes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(req_id, tx);
        if let Err(err) = self.inner.send_frame(SomadClientFrame::Unsubscribe {
            id: req_id,
            subscription_id,
        }) {
            self.inner
                .pending_unsubscribes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&req_id);
            return Err(err);
        }
        match tokio::time::timeout(self.inner.endpoint.request_timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ClientError::Disconnected),
            Err(_) => {
                self.inner
                    .pending_unsubscribes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&req_id);
                Err(ClientError::Timeout)
            }
        }
    }

    async fn unsubscribe_local(&self, local_key: u64) -> Result<UnsubscribedAck, ClientError> {
        enum UnsubTarget {
            Active(SubscriptionId),
            Pending(oneshot::Receiver<Result<UnsubscribedAck, ClientError>>),
            Missing,
        }
        let target = {
            let mut saved = self
                .inner
                .saved_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(sub_id) = saved.get(&local_key).and_then(|s| {
                *s.current_sub_id
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            }) {
                UnsubTarget::Active(sub_id)
            } else {
                let mut pending = self
                    .inner
                    .pending_subscribes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(p) = pending.values_mut().find(|p| p.local_key == local_key) {
                    let (tx, rx) = oneshot::channel();
                    p.abandoned = true;
                    p.retire_tx = Some(tx);
                    saved.remove(&local_key);
                    UnsubTarget::Pending(rx)
                } else {
                    UnsubTarget::Missing
                }
            }
        };
        match target {
            UnsubTarget::Active(sub_id) => self.unsubscribe(sub_id).await,
            UnsubTarget::Pending(rx) => {
                match tokio::time::timeout(self.inner.endpoint.request_timeout, rx).await {
                    Ok(Ok(res)) => res,
                    Ok(Err(_)) => Err(ClientError::Disconnected),
                    Err(_) => Err(ClientError::Timeout),
                }
            }
            UnsubTarget::Missing => Err(ClientError::Disconnected),
        }
    }

    /// Closes this connection and stops automatic reconnects.
    /// Returns the current client revocation fence epoch.
    pub fn client_fence_epoch(&self) -> u64 {
        self.inner.client_fence_epoch.load(Ordering::Acquire)
    }

    /// Returns the highest observed authoritative `policy_generation` for `host_id`.
    pub fn known_policy_generation(&self, host_id: HostId) -> Option<u64> {
        self.inner
            .known_policy_generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&host_id)
            .copied()
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.shutdown.notify_waiters();
        self.inner.state_tx.send_replace(ConnectionState::Closed);
        let _ = self.inner.events_tx.send(ConnectionEvent::Closed);
    }
}

async fn run_connection_loop(
    inner: Arc<ConnectionInner>,
    mut initial: Option<(HandshakeOutcome, mpsc::Receiver<SomadClientFrame>)>,
) {
    let mut attempt = 0usize;
    loop {
        if inner.closed.load(Ordering::Acquire) {
            inner.fail_pending(|| ClientError::Closed);
            *inner
                .outbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            inner.state_tx.send_replace(ConnectionState::Closed);
            let _ = inner.events_tx.send(ConnectionEvent::Closed);
            return;
        }

        let (outcome, out_rx, pending_resubscribes) = if let Some((ready, rx)) = initial.take() {
            (ready, rx, VecDeque::new())
        } else {
            let connect_res = tokio::select! {
                () = inner.shutdown.notified() => {
                    inner.fail_pending(|| ClientError::Closed);
                    *inner.outbox.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                    inner.state_tx.send_replace(ConnectionState::Closed);
                    let _ = inner.events_tx.send(ConnectionEvent::Closed);
                    return;
                }
                res = connect_and_handshake(&inner.endpoint) => res,
            };
            if inner.closed.load(Ordering::Acquire) {
                inner.fail_pending(|| ClientError::Closed);
                *inner
                    .outbox
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                inner.state_tx.send_replace(ConnectionState::Closed);
                let _ = inner.events_tx.send(ConnectionEvent::Closed);
                return;
            }
            match connect_res {
                Ok(ready) => {
                    let resubscribes = inner
                        .handle_hello_on_connect(&ready.hello, ready.peer_tls_fingerprint.as_ref())
                        .into_iter()
                        .map(SomadClientFrame::Subscribe)
                        .collect();
                    let (out_tx, out_rx) = mpsc::channel(inner.endpoint.outbox_capacity.max(16));
                    *inner
                        .outbox
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(out_tx);
                    inner
                        .state_tx
                        .send_replace(ConnectionState::Connected(Box::new(ready.hello.clone())));
                    let _ = inner
                        .events_tx
                        .send(ConnectionEvent::Connected(ready.hello.clone()));
                    attempt = 0;
                    (ready, out_rx, resubscribes)
                }
                Err(err) => {
                    handle_disconnect(&inner, err, &mut attempt).await;
                    if inner.closed.load(Ordering::Acquire) {
                        return;
                    }
                    if let Some(max) = inner.endpoint.reconnect.max_attempts
                        && attempt > max
                    {
                        inner.closed.store(true, Ordering::Release);
                        inner.state_tx.send_replace(ConnectionState::Closed);
                        let _ = inner.events_tx.send(ConnectionEvent::Closed);
                        return;
                    }
                    continue;
                }
            }
        };

        let err = Box::pin(drive_stream(&inner, outcome, out_rx, pending_resubscribes)).await;
        handle_disconnect(&inner, err, &mut attempt).await;
        if inner.closed.load(Ordering::Acquire) {
            return;
        }
        if let Some(max) = inner.endpoint.reconnect.max_attempts
            && attempt > max
        {
            inner.closed.store(true, Ordering::Release);
            inner.state_tx.send_replace(ConnectionState::Closed);
            let _ = inner.events_tx.send(ConnectionEvent::Closed);
            return;
        }
    }
}

async fn handle_disconnect(inner: &ConnectionInner, err: ClientError, attempt: &mut usize) {
    *inner
        .outbox
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    inner.fail_pending(|| ClientError::Disconnected);
    if inner.closed.load(Ordering::Acquire) {
        return;
    }
    *attempt += 1;
    if let Some(max) = inner.endpoint.reconnect.max_attempts
        && *attempt > max
    {
        return;
    }
    let last_error = err.to_string();
    inner.state_tx.send_replace(ConnectionState::Reconnecting {
        attempt: *attempt,
        last_error: last_error.clone(),
    });
    let _ = inner.events_tx.send(ConnectionEvent::Reconnecting {
        attempt: *attempt,
        last_error,
    });
    let delay = inner.endpoint.reconnect.delay_for_attempt(*attempt);
    tokio::select! {
        () = sleep(delay) => {}
        () = inner.shutdown.notified() => {}
    }
}

async fn drive_stream(
    inner: &ConnectionInner,
    ready: HandshakeOutcome,
    mut out_rx: mpsc::Receiver<SomadClientFrame>,
    mut pending_resubscribes: VecDeque<SomadClientFrame>,
) -> ClientError {
    let mut reader = ready.reader;
    let mut writer = ready.writer;
    let heartbeat_ms = ready.hello.limits.heartbeat_ms.max(100);
    let heartbeat_interval = Duration::from_millis(heartbeat_ms);
    let timeout_factor = inner.endpoint.reconnect.heartbeat_timeout_factor.max(2);
    let heartbeat_timeout = heartbeat_interval.saturating_mul(timeout_factor);
    let mut ping_timer = tokio::time::interval(heartbeat_interval);
    ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so we don't ping immediately after hello.
    let _ = ping_timer.tick().await;
    let mut last_activity = Instant::now();

    let mut write_buf: Vec<u8> = Vec::new();
    let mut write_pos: usize = 0;

    loop {
        {
            let mut internal = inner
                .internal_outbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while let Some(frame) = internal.pop_front() {
                pending_resubscribes.push_back(frame);
            }
        }
        if write_pos == write_buf.len() {
            if let Some(frame) = pending_resubscribes.pop_front() {
                match writer.encode(&frame) {
                    Ok(bytes) => {
                        write_buf = bytes;
                        write_pos = 0;
                    }
                    Err(err) => return err,
                }
            } else {
                write_buf.clear();
                write_pos = 0;
            }
        }

        let has_write = write_pos < write_buf.len();

        tokio::select! {
            () = inner.shutdown.notified() => {
                return ClientError::Closed;
            }
            () = inner.internal_notify.notified() => {}
            write_res = writer.inner_mut().write(&write_buf[write_pos..]), if has_write => {
                match write_res {
                    Ok(0) => return ClientError::Disconnected,
                    Ok(n) => {
                        write_pos += n;
                        if write_pos == write_buf.len()
                            && pending_resubscribes.is_empty()
                            && let Err(err) = writer.inner_mut().flush().await
                        {
                            return ClientError::Transport(err);
                        }
                    }
                    Err(err) => return ClientError::Transport(err),
                }
            }
            maybe_out = out_rx.recv() => {
                match maybe_out {
                    Some(frame) => {
                        pending_resubscribes.push_back(frame);
                    }
                    None => return ClientError::Closed,
                }
            }
            read_res = reader.next_frame::<SomadServerFrame>() => {
                match read_res {
                    Ok(Some(frame)) => {
                        if let Err(err) = inner.handle_server_frame(frame, &mut last_activity) {
                            return err;
                        }
                    }
                    Ok(None) => return ClientError::Disconnected,
                    Err(err) => return err,
                }
            }
            _ = ping_timer.tick() => {
                if last_activity.elapsed() >= heartbeat_timeout {
                    return ClientError::Timeout;
                }
                let ping = SomadClientFrame::Ping(PingFrame {
                    nonce: inner.next_ping_nonce(),
                });
                pending_resubscribes.push_back(ping);
            }
        }
    }
}

async fn open_stream(
    transport: &TransportConfig,
) -> Result<(BoxedStream, Option<CapturedCertDigest>), ClientError> {
    match transport {
        TransportConfig::Unix { path } => {
            let stream = UnixStream::connect(path).await?;
            Ok((Box::new(stream), None))
        }
        TransportConfig::Tcp { addr, tls } => {
            let tcp = TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            if let Some(tls_cfg) = tls {
                let prepared = build_tls_connector(tls_cfg)?;
                let tls_stream = prepared
                    .connector
                    .connect(prepared.server_name, tcp)
                    .await
                    .map_err(|err| ClientError::Tls(err.to_string()))?;
                Ok((Box::new(tls_stream), Some(prepared.peer_digest)))
            } else {
                Ok((Box::new(tcp), None))
            }
        }
    }
}

type PairingChallenge = (String, [u8; 32]);

fn build_client_auth(
    auth_cfg: &ClientAuthConfig,
    peer_digest: Option<&CapturedCertDigest>,
) -> Result<(Option<ClientAuth>, Option<PairingChallenge>), ClientError> {
    match auth_cfg {
        ClientAuthConfig::None => Ok((None, None)),
        ClientAuthConfig::Bearer(token) => Ok((
            Some(ClientAuth::Bearer {
                token: token.clone(),
            }),
            None,
        )),
        ClientAuthConfig::ScopedBearer { agent, token } => Ok((
            Some(ClientAuth::ScopedBearer {
                agent: agent.clone(),
                token: token.clone(),
            }),
            None,
        )),
        ClientAuthConfig::Pair { code, device_name } => {
            let cert_sha256 = peer_digest
                .and_then(CapturedCertDigest::get)
                .ok_or_else(|| {
                    ClientError::Tls(
                        "pairing auth requires TLS transport with server certificate".to_owned(),
                    )
                })?;
            let proof = client_pairing_proof(code, &cert_sha256)?;
            Ok((
                Some(ClientAuth::Pair {
                    proof,
                    device_name: device_name.clone(),
                }),
                Some((code.clone(), cert_sha256)),
            ))
        }
    }
}

async fn connect_and_handshake(endpoint: &HostEndpoint) -> Result<HandshakeOutcome, ClientError> {
    let (stream, peer_digest) = open_stream(&endpoint.transport).await?;
    let (auth, expected_pairing_code) = build_client_auth(&endpoint.auth, peer_digest.as_ref())?;

    let client_hello = ClientHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Somad,
        client: endpoint.client_info.clone(),
        requested_capabilities: endpoint.requested_capabilities.clone(),
        auth,
    };

    let peer_tls_fingerprint = peer_digest
        .as_ref()
        .and_then(CapturedCertDigest::fingerprint);

    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FrameReader::new_pre_auth(read_half);
    let mut writer = FrameWriter::new(write_half, MAX_HELLO_BYTES);

    writer
        .send(&SomadClientFrame::Hello(client_hello.clone()))
        .await?;

    let frame = tokio::time::timeout(
        endpoint.request_timeout,
        reader.next_frame::<SomadServerFrame>(),
    )
    .await
    .map_err(|_| ClientError::Timeout)??
    .ok_or(ClientError::Disconnected)?;

    let server_hello = match frame {
        SomadServerFrame::Hello(hello) => hello,
        SomadServerFrame::Error(err_frame) => return Err(ClientError::Server(err_frame)),
        other => {
            return Err(ClientError::Protocol(format!(
                "expected server hello, got {other:?}"
            )));
        }
    };

    if server_hello.wire_version != WIRE_MAJOR {
        return Err(ClientError::Protocol(format!(
            "unsupported server wire_version {}; expected {WIRE_MAJOR}",
            server_hello.wire_version
        )));
    }
    if server_hello.service != ServiceKind::Somad {
        return Err(ClientError::Protocol(format!(
            "expected {:?} server, got {:?}",
            ServiceKind::Somad,
            server_hello.service
        )));
    }
    validate_handshake(&client_hello, ServiceKind::Somad)?;

    if let Some((code, cert_sha256)) = expected_pairing_code {
        let paired = server_hello.paired.as_ref().ok_or_else(|| {
            ClientError::Server(synapse::error::ErrorFrame {
                id: None,
                code: ErrorCode::InvalidPairingCode,
                message: "server hello omitted paired device proof".to_owned(),
                retryable: false,
            })
        })?;
        let expected_server_proof = synapse::handshake::server_pairing_proof(&code, &cert_sha256)?;
        if !verify_pairing_proof(&expected_server_proof, &paired.server_proof) {
            return Err(ClientError::InvalidPairingProof);
        }
    }

    let max_frame_bytes = usize::try_from(server_hello.limits.max_frame_bytes)
        .unwrap_or(MAX_FRAME_BYTES)
        .min(MAX_FRAME_BYTES);
    reader.enter_post_auth(max_frame_bytes)?;
    writer.set_max_len(max_frame_bytes);

    Ok(HandshakeOutcome {
        hello: server_hello,
        peer_tls_fingerprint,
        reader,
        writer,
    })
}
