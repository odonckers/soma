//! Multiplexed Synapse client connection for `engramd`.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustls::pki_types::ServerName;
use synapse::engram::{
    EngramClientFrame, EngramEvent, EngramRequest, EngramResponse, EngramServerFrame,
    EngramSnapshot, EngramSubscribeRequest, ScopeAssertion,
};
use synapse::envelopes::{PingFrame, RequestEnvelope, ResyncFrame, SubscribedAck};
use synapse::error::{ErrorCode, ErrorFrame};
use synapse::framing::{FrameDecoder, MAX_FRAME_BYTES, MAX_HELLO_BYTES};
use synapse::handshake::{
    Capability, ClientHello, ClientInfo, ServerHello, ServiceKind, WIRE_MAJOR,
};
use synapse::ids::{CertFingerprint, RequestId, SubscriptionId};
use synapse::replay::{ClientResumeDecision, CursorBinding, validate_client_resume};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::config::{ClientConfig, EngramEndpoint};
use crate::framing::{read_server_frame, write_client_frame, write_post_auth_frame};
use crate::tls::build_tls_connector;

/// Errors returned by `engram-client` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// Connection failed or timed out before a response arrived.
    Transport(String),
    /// Operation exceeded its configured monotonic deadline.
    Timeout {
        operation: &'static str,
        elapsed_ms: u64,
    },
    /// Server rejected TLS pin or peer identity.
    Tls(String),
    /// Server returned a typed Synapse `ErrorFrame`.
    Server(ErrorFrame),
    /// Unexpected frame or response variant.
    Protocol(String),
}

impl ClientError {
    /// Returns true if this error represents an offline/unreachable/timeout failure
    /// eligible for non-blocking degradation in [`crate::degraded`].
    pub fn is_degradable(&self) -> bool {
        match self {
            Self::Transport(_) | Self::Timeout { .. } => true,
            Self::Server(frame) => {
                matches!(
                    frame.code,
                    ErrorCode::Unavailable | ErrorCode::EngramUnavailable | ErrorCode::TimedOut
                )
            }
            Self::Tls(_) | Self::Protocol(_) => false,
        }
    }

    /// Returns true if this error represents a hard security or protocol violation
    /// that must never be swallowed by degradation.
    pub fn is_security_or_protocol_error(&self) -> bool {
        match self {
            Self::Tls(_) | Self::Protocol(_) => true,
            Self::Server(frame) => matches!(
                frame.code,
                ErrorCode::Forbidden
                    | ErrorCode::Unauthenticated
                    | ErrorCode::VersionMismatch
                    | ErrorCode::WrongService
                    | ErrorCode::HelloRequired
            ),
            Self::Transport(_) | Self::Timeout { .. } => false,
        }
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
            Self::Timeout {
                operation,
                elapsed_ms,
            } => write!(f, "{operation} timed out after {elapsed_ms}ms"),
            Self::Tls(msg) => write!(f, "TLS error: {msg}"),
            Self::Server(frame) => write!(f, "{}: {}", frame.code, frame.message),
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Live subscription item received from `engramd`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionItem {
    Subscribed(SubscribedAck),
    Snapshot(synapse::envelopes::SnapshotEnvelope<EngramSnapshot>),
    Event(synapse::envelopes::EventEnvelope<EngramEvent>),
    Resync(ResyncFrame),
}

type PendingMap =
    Arc<Mutex<BTreeMap<RequestId, oneshot::Sender<Result<EngramServerFrame, ClientError>>>>>;
type PendingSubMap = Arc<
    Mutex<
        BTreeMap<
            RequestId,
            oneshot::Sender<
                Result<(SubscriptionId, mpsc::UnboundedReceiver<SubscriptionItem>), ClientError>,
            >,
        >,
    >,
>;
type SubMap = Arc<Mutex<BTreeMap<SubscriptionId, mpsc::UnboundedSender<SubscriptionItem>>>>;
type StandingCache = Arc<Mutex<BTreeMap<(String, String, Option<String>, String), String>>>;

/// Connected, multiplexed Synapse client handle for `engramd`.
#[derive(Clone)]
pub struct EngramClient {
    config: ClientConfig,
    server_hello: ServerHello,
    peer_tls_fingerprint: Option<CertFingerprint>,
    outbound_tx: mpsc::UnboundedSender<EngramClientFrame>,
    pending: PendingMap,
    pending_subs: PendingSubMap,
    subs: SubMap,
    next_id: Arc<AtomicU64>,
    standing_cache: StandingCache,
}

impl EngramClient {
    /// Connects to `engramd`, verifies Unix socket ownership/mode or TLS 1.3 pin, and completes handshake.
    pub async fn connect(config: ClientConfig) -> Result<Self, ClientError> {
        match &config.endpoint {
            EngramEndpoint::Unix { path } => {
                // Verify 0600 mode & owner before connecting/sending credentials.
                let meta = std::fs::metadata(path)
                    .map_err(|e| ClientError::Transport(format!("stat unix socket: {e}")))?;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(ClientError::Protocol(format!(
                        "refusing Unix socket {} with overly permissive mode {mode:o}",
                        path.display()
                    )));
                }
                let connect_fut = UnixStream::connect(path);
                let stream = tokio::time::timeout(config.deadlines.unix_connect, connect_fut)
                    .await
                    .map_err(|_| ClientError::Timeout {
                        operation: "unix_connect",
                        elapsed_ms: u64::try_from(config.deadlines.unix_connect.as_millis())
                            .unwrap_or(u64::MAX),
                    })?
                    .map_err(|e| ClientError::Transport(format!("unix connect: {e}")))?;

                let euid = rustix::process::geteuid().as_raw();
                let cred = stream
                    .peer_cred()
                    .map_err(|e| ClientError::Transport(format!("peer_cred: {e}")))?;
                if cred.uid() != euid {
                    return Err(ClientError::Protocol(format!(
                        "unix socket owner uid {} does not match euid {euid}",
                        cred.uid()
                    )));
                }
                Self::handshake_stream(config, stream, None).await
            }
            EngramEndpoint::TcpTls {
                addr,
                server_name,
                tls,
            } => {
                let connector = build_tls_connector(tls).map_err(ClientError::Tls)?;
                let server_name = ServerName::try_from(server_name.clone())
                    .map_err(|e| ClientError::Tls(format!("invalid server_name: {e}")))?;
                let pinned_fp = tls.pinned_fingerprint.clone();

                let connect_fut = TcpStream::connect(addr);
                let tcp = tokio::time::timeout(config.deadlines.tcp_connect, connect_fut)
                    .await
                    .map_err(|_| ClientError::Timeout {
                        operation: "tcp_connect",
                        elapsed_ms: u64::try_from(config.deadlines.tcp_connect.as_millis())
                            .unwrap_or(u64::MAX),
                    })?
                    .map_err(|e| ClientError::Transport(format!("tcp connect: {e}")))?;

                let tls_stream = tokio::time::timeout(
                    config.deadlines.handshake,
                    connector.connect(server_name, tcp),
                )
                .await
                .map_err(|_| ClientError::Timeout {
                    operation: "tls_handshake",
                    elapsed_ms: u64::try_from(config.deadlines.handshake.as_millis())
                        .unwrap_or(u64::MAX),
                })?
                .map_err(|e| ClientError::Tls(format!("tls handshake failed: {e}")))?;

                Self::handshake_stream(config, tls_stream, pinned_fp).await
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn handshake_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        config: ClientConfig,
        stream: S,
        peer_tls_fingerprint: Option<CertFingerprint>,
    ) -> Result<Self, ClientError> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let hello = ClientHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Engramd,
            client: ClientInfo {
                name: config.client_name.clone(),
                version: config.client_version.clone(),
            },
            requested_capabilities: BTreeSet::from([
                Capability::EngramDocGateway,
                Capability::EngramMountedDocs,
                Capability::EngramWorkspaceDocs,
                Capability::EngramTerminology,
                Capability::EngramMemories,
                Capability::EngramRecall,
                Capability::EngramPriming,
                Capability::EngramImportExport,
                Capability::EngramSupersede,
                Capability::EngramSpacedUse,
                Capability::EngramTriggers,
                Capability::EngramDream,
                Capability::EngramWorkingSelf,
                Capability::EngramActiveClock,
                Capability::EngramCursorReplay,
            ]),
            auth: config.auth.clone(),
        };

        tokio::time::timeout(
            config.deadlines.handshake,
            write_client_frame(
                &mut writer,
                &EngramClientFrame::Hello(hello),
                MAX_HELLO_BYTES,
            ),
        )
        .await
        .map_err(|_| ClientError::Timeout {
            operation: "hello_write",
            elapsed_ms: u64::try_from(config.deadlines.handshake.as_millis()).unwrap_or(u64::MAX),
        })?
        .map_err(ClientError::Transport)?;

        let mut decoder = FrameDecoder::new(MAX_HELLO_BYTES);
        let mut scratch = vec![0u8; 8_192];
        let server_frame = tokio::time::timeout(
            config.deadlines.handshake,
            read_server_frame(&mut reader, &mut decoder, &mut scratch, true),
        )
        .await
        .map_err(|_| ClientError::Timeout {
            operation: "hello_read",
            elapsed_ms: u64::try_from(config.deadlines.handshake.as_millis()).unwrap_or(u64::MAX),
        })?
        .map_err(ClientError::Transport)?;

        let server_hello = match server_frame {
            EngramServerFrame::Hello(sh) => {
                if sh.wire_version != WIRE_MAJOR {
                    return Err(ClientError::Server(ErrorFrame::connection(
                        ErrorCode::VersionMismatch,
                        format!("unexpected wire_version {}", sh.wire_version),
                    )));
                }
                if sh.service != ServiceKind::Engramd {
                    return Err(ClientError::Server(ErrorFrame::connection(
                        ErrorCode::WrongService,
                        format!("expected engramd, got {:?}", sh.service),
                    )));
                }
                sh
            }
            EngramServerFrame::Error(err) => return Err(ClientError::Server(err)),
            other => {
                return Err(ClientError::Protocol(format!(
                    "expected Hello frame, got {other:?}"
                )));
            }
        };

        decoder.set_max_len(MAX_FRAME_BYTES);
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<EngramClientFrame>();
        let pending: PendingMap = Arc::new(Mutex::new(BTreeMap::new()));
        let pending_subs: PendingSubMap = Arc::new(Mutex::new(BTreeMap::new()));
        let subs: SubMap = Arc::new(Mutex::new(BTreeMap::new()));

        let pending_reader = Arc::clone(&pending);
        let pending_subs_reader = Arc::clone(&pending_subs);
        let subs_reader = Arc::clone(&subs);
        let outbound_pong = outbound_tx.downgrade();
        tokio::spawn(async move {
            // Buffer Snapshot/Event/Resync frames arriving before Subscribed ACK
            // (permitted by Synapse wire contract) so they are never lost.
            let mut early_subs: BTreeMap<SubscriptionId, Vec<SubscriptionItem>> = BTreeMap::new();
            loop {
                let frame =
                    match read_server_frame(&mut reader, &mut decoder, &mut scratch, false).await {
                        Ok(f) => f,
                        Err(msg) => {
                            let mut p = pending_reader.lock().await;
                            for (_, tx) in std::mem::take(&mut *p) {
                                let _ = tx.send(Err(ClientError::Transport(msg.clone())));
                            }
                            let mut ps = pending_subs_reader.lock().await;
                            for (_, tx) in std::mem::take(&mut *ps) {
                                let _ = tx.send(Err(ClientError::Transport(msg.clone())));
                            }
                            // Drop all active subscription senders so receivers observe EOF promptly.
                            subs_reader.lock().await.clear();
                            break;
                        }
                    };
                match frame {
                    EngramServerFrame::Ping(p) => {
                        if let Some(tx) = outbound_pong.upgrade() {
                            let _ =
                                tx.send(EngramClientFrame::Pong(synapse::envelopes::PongFrame {
                                    nonce: p.nonce,
                                }));
                        }
                    }
                    EngramServerFrame::Response(ref resp) => {
                        let id = resp.id;
                        if let Some(tx) = pending_reader.lock().await.remove(&id) {
                            let _ = tx.send(Ok(frame));
                        }
                    }
                    EngramServerFrame::Subscribed { id, ack } => {
                        let (sub_tx, sub_rx) = mpsc::unbounded_channel();
                        let _ = sub_tx.send(SubscriptionItem::Subscribed(ack));
                        if let Some(buffered) = early_subs.remove(&ack.subscription_id) {
                            for item in buffered {
                                let _ = sub_tx.send(item);
                            }
                        }
                        subs_reader.lock().await.insert(ack.subscription_id, sub_tx);
                        if let Some(tx) = pending_subs_reader.lock().await.remove(&id) {
                            let _ = tx.send(Ok((ack.subscription_id, sub_rx)));
                        }
                    }
                    EngramServerFrame::Unsubscribed { id, .. } => {
                        if let Some(tx) = pending_reader.lock().await.remove(&id) {
                            let _ = tx.send(Ok(frame));
                        }
                    }
                    EngramServerFrame::Error(ref err) => {
                        if let Some(id) = err.id {
                            if let Some(tx) = pending_reader.lock().await.remove(&id) {
                                let _ = tx.send(Err(ClientError::Server(err.clone())));
                            } else if let Some(tx) = pending_subs_reader.lock().await.remove(&id) {
                                let _ = tx.send(Err(ClientError::Server(err.clone())));
                            }
                        } else {
                            let mut p = pending_reader.lock().await;
                            for (_, tx) in std::mem::take(&mut *p) {
                                let _ = tx.send(Err(ClientError::Server(err.clone())));
                            }
                            let mut ps = pending_subs_reader.lock().await;
                            for (_, tx) in std::mem::take(&mut *ps) {
                                let _ = tx.send(Err(ClientError::Server(err.clone())));
                            }
                            subs_reader.lock().await.clear();
                            break;
                        }
                    }
                    EngramServerFrame::Snapshot(snap) => {
                        let sid = snap.subscription_id;
                        let item = SubscriptionItem::Snapshot(snap);
                        let map = subs_reader.lock().await;
                        if let Some(tx) = map.get(&sid) {
                            let _ = tx.send(item);
                        } else {
                            early_subs.entry(sid).or_default().push(item);
                        }
                    }
                    EngramServerFrame::Event(ev) => {
                        let sid = ev.subscription_id;
                        let item = SubscriptionItem::Event(ev);
                        let map = subs_reader.lock().await;
                        if let Some(tx) = map.get(&sid) {
                            let _ = tx.send(item);
                        } else {
                            early_subs.entry(sid).or_default().push(item);
                        }
                    }
                    EngramServerFrame::Resync(resync) => {
                        let sid = resync.subscription_id;
                        let item = SubscriptionItem::Resync(resync);
                        let map = subs_reader.lock().await;
                        if let Some(tx) = map.get(&sid) {
                            let _ = tx.send(item);
                        } else {
                            early_subs.entry(sid).or_default().push(item);
                        }
                    }
                    EngramServerFrame::Hello(_) | EngramServerFrame::Pong(_) => {}
                }
            }
        });

        tokio::spawn(async move {
            while let Some(frame) = outbound_rx.recv().await {
                if write_post_auth_frame(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut writer).await;
        });

        Ok(Self {
            config,
            server_hello,
            peer_tls_fingerprint,
            outbound_tx,
            pending,
            pending_subs,
            subs,
            next_id: Arc::new(AtomicU64::new(1)),
            standing_cache: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    /// Returns the server's `ServerHello`.
    pub fn server_hello(&self) -> &ServerHello {
        &self.server_hello
    }

    /// Returns the configured [`ClientConfig`].
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Validates a saved [`CursorBinding`] against this connection's `ServerHello`.
    pub fn validate_cursor(&self, cursor: &CursorBinding) -> ClientResumeDecision {
        validate_client_resume(
            cursor,
            &self.server_hello,
            self.peer_tls_fingerprint.as_ref(),
        )
    }

    /// Sends a keepalive ping frame.
    pub fn send_ping(&self, nonce: u64) -> Result<(), ClientError> {
        self.outbound_tx
            .send(EngramClientFrame::Ping(PingFrame { nonce }))
            .map_err(|_| ClientError::Transport("outbound channel closed".to_owned()))
    }

    /// Accesses the internal standing-layer text cache map.
    pub(crate) fn standing_cache(&self) -> &StandingCache {
        &self.standing_cache
    }

    /// Sends a typed RPC request (optionally carrying a signed `ScopeAssertion`) with deadline.
    pub async fn call_with_deadline(
        &self,
        body: EngramRequest,
        assertion: Option<&ScopeAssertion>,
        deadline: Duration,
        operation: &'static str,
    ) -> Result<EngramResponse, ClientError> {
        let id = RequestId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);

        let frame = if let Some(a) = assertion {
            EngramClientFrame::ScopedRequest {
                id,
                assertion: Box::new(a.clone()),
                body: Box::new(body),
            }
        } else {
            EngramClientFrame::Request(RequestEnvelope { id, body })
        };

        if self.outbound_tx.send(frame).is_err() {
            self.pending.lock().await.remove(&id);
            return Err(ClientError::Transport("connection closed".to_owned()));
        }

        let start = tokio::time::Instant::now();
        let res = tokio::time::timeout(deadline, rx).await;
        match res {
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(ClientError::Timeout {
                    operation,
                    elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                })
            }
            Ok(Err(_)) => Err(ClientError::Transport(
                "response channel dropped".to_owned(),
            )),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Ok(Ok(EngramServerFrame::Response(resp)))) => Ok(resp.body),
            Ok(Ok(Ok(other))) => Err(ClientError::Protocol(format!(
                "unexpected response frame: {other:?}"
            ))),
        }
    }

    /// Opens a live subscription stream and returns `(SubscriptionId, UnboundedReceiver<SubscriptionItem>)`.
    pub async fn subscribe(
        &self,
        target: synapse::engram::EngramSubscriptionTarget,
        after: Option<synapse::ids::Sequence>,
        assertion: Option<&ScopeAssertion>,
    ) -> Result<(SubscriptionId, mpsc::UnboundedReceiver<SubscriptionItem>), ClientError> {
        let id = RequestId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        self.pending_subs.lock().await.insert(id, tx);

        let frame = EngramClientFrame::Subscribe(EngramSubscribeRequest {
            id,
            target,
            after,
            scope_assertion: assertion.map(|a| Box::new(a.clone())),
        });
        if self.outbound_tx.send(frame).is_err() {
            self.pending_subs.lock().await.remove(&id);
            return Err(ClientError::Transport("connection closed".to_owned()));
        }

        match tokio::time::timeout(self.config.deadlines.rpc, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(ClientError::Transport(
                "subscribe channel dropped".to_owned(),
            )),
            Err(_) => {
                self.pending_subs.lock().await.remove(&id);
                Err(ClientError::Timeout {
                    operation: "subscribe",
                    elapsed_ms: u64::try_from(self.config.deadlines.rpc.as_millis())
                        .unwrap_or(u64::MAX),
                })
            }
        }
    }

    /// Closes an active subscription.
    pub async fn unsubscribe(&self, subscription_id: SubscriptionId) -> Result<(), ClientError> {
        let id = RequestId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);
        if self
            .outbound_tx
            .send(EngramClientFrame::Unsubscribe {
                id,
                subscription_id,
            })
            .is_err()
        {
            self.pending.lock().await.remove(&id);
            return Err(ClientError::Transport("connection closed".to_owned()));
        }
        let _ = tokio::time::timeout(self.config.deadlines.rpc, rx).await;
        self.subs.lock().await.remove(&subscription_id);
        Ok(())
    }
}
