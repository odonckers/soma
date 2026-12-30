//! Core `SomadNode` runtime serving Synapse Wire v1 over Unix, `PairedTls`, and `PeerTls`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use synapse::envelopes::{
    EventEnvelope, PongFrame, ResponseEnvelope, ResyncFrame, SnapshotEnvelope, SubscribedAck,
    UnsubscribedAck,
};
use synapse::error::{ErrorCode, ErrorFrame};
use synapse::framing::{MAX_FRAME_BYTES, MAX_HELLO_BYTES};
use synapse::handshake::{
    Capability, ClientAuth, ClientHello, DEFAULT_HEARTBEAT_MS, FrameLimits, PairedDevice,
    ServerHello, ServerIdentity, ServiceKind, VisibilityGrantSummary, WIRE_MAJOR,
    negotiate_capabilities, validate_handshake,
};
use synapse::ids::{
    AgentSlug, BotId, DaemonName, HostId, ItemId, QualifiedAddress, RequestId, Sequence,
    SubscriptionId, ThreadId, TurnId,
};
use synapse::replay::{CreditWindow, ResyncReason, ServerResumePlan, evaluate_server_resume};
use synapse::somad::{
    BotDescriptor, HostDescriptor, Presence, ProjectChatBinding, ProjectRecord, SessionKind,
    SomadClientFrame, SomadRequest, SomadResponse, SomadServerFrame, SomadSnapshot,
    SomadSubscribeRequest, SomadSubscriptionTarget, TurnDeltaFrame,
};
use synapse::visibility::{
    ConnectionRole, PrivilegedOperatorAction, TransportTrust, can_list_contact,
    can_perform_operator_action, can_read_peer_tainted_thread,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, broadcast};
use uuid::Uuid;

use crate::authz::{
    AuditLedger, AuthContext, AuthPrincipal, Classification, CompiledPolicy, HostSigningKey,
    PolicyEpochStore, decide_approval, evaluate_effective_scope,
};
use crate::config::{DefaultDeviceRole, OwnerRecord, SomadConfig, load_or_create_owner};
use crate::engram_bridge::{DisabledEngramConnector, EngramConnector, WireEngramConnector};
use crate::executor::{DeterministicRunner, RunExecutor};
use crate::fs_util::{ensure_private_dir, resolve_path, sha256_hex};
use crate::store::{BroadcastEvent, EventStore};
use crate::transport::paired_tls::{HostTlsIdentity, PairingRegistry};
use crate::transport::peer_tls::PeerRegistry;
use crate::transport::unix::LocalUnixListener;
use crate::transport::{HANDSHAKE_DEADLINE, pre_auth_decoder, read_hello_frame, write_async_frame};

/// Authenticated session context bound to a single wire connection.
#[derive(Debug, Clone)]
pub struct ConnectionContext {
    pub trust: TransportTrust,
    pub role: ConnectionRole,
    pub principal_id: String,
    pub principal_uuid: Uuid,
    pub scoped_bot: Option<AgentSlug>,
    pub delegators: Vec<AuthPrincipal>,
}

/// Capabilities advertised by `somad`.
pub fn somad_offered_capabilities() -> BTreeSet<Capability> {
    [
        Capability::SomadCore,
        Capability::Workflows,
        Capability::StagedIssues,
        Capability::IssueProperties,
        Capability::InboxGrouping,
        Capability::ApprovalsIdempotent,
        Capability::CursorReplay,
        Capability::TurnStreamingCredit,
        Capability::Squads,
        Capability::Autopilots,
        Capability::PeerHandoffs,
        Capability::DevicePairing,
        Capability::ActivityQuery,
        Capability::EngramDocGateway,
    ]
    .into_iter()
    .collect()
}

/// Builds the configured `EngramConnector` from `somad.toml`, shared by `SomadNode::open`
/// and offline `soma peer revoke` so both always target the exact configured Engram endpoint.
pub fn build_engram_connector(
    config: &SomadConfig,
    config_base_dir: &Path,
    tls_identity: &HostTlsIdentity,
    engram_override: Option<Arc<dyn EngramConnector>>,
) -> Result<Arc<dyn EngramConnector>, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(custom) = engram_override {
        Ok(custom)
    } else if let Some(sock) = &config.engram.socket {
        Ok(Arc::new(WireEngramConnector::new(resolve_path(
            config_base_dir,
            sock,
        ))))
    } else if let Some(tcp_addr) = &config.engram.tcp_addr {
        let pinned = config
            .engram
            .tls_spki_sha256
            .clone()
            .unwrap_or_else(|| tls_identity.spki_sha256_hex());
        let server_name = config
            .engram
            .server_name
            .clone()
            .unwrap_or_else(|| config.host.name.clone());
        let tls_cfg = crate::transport::peer_tls::build_peer_client_config(tls_identity, pinned)?;
        Ok(Arc::new(WireEngramConnector::new_tcp_mtls(
            tcp_addr.clone(),
            tls_cfg,
            server_name,
        )))
    } else {
        Ok(Arc::new(DisabledEngramConnector))
    }
}

type ActivePeerConnMap = BTreeMap<Uuid, Vec<(u64, tokio::sync::oneshot::Sender<()>)>>;

/// Shared runtime state for a running `soma` (Soma Node) instance.
pub struct SomadNode {
    pub state_dir: PathBuf,
    pub instance_id: String,
    pub config: SomadConfig,
    /// Current live configuration kept in lockstep with `policy` under `policy_reload_lock`.
    pub live_config: RwLock<SomadConfig>,
    /// Serializes policy compilation and publication across `reload_policy` and `revoke_peer`.
    pub policy_reload_lock: Mutex<()>,
    pub owner: Option<OwnerRecord>,
    pub policy: RwLock<Arc<CompiledPolicy>>,
    pub epoch_store: Mutex<PolicyEpochStore>,
    pub store: RwLock<EventStore>,
    pub signing_key: HostSigningKey,
    pub tls_identity: HostTlsIdentity,
    pub pairing: PairingRegistry,
    pub peers: PeerRegistry,
    pub engram: Arc<dyn EngramConnector>,
    pub executor: Arc<dyn RunExecutor>,
    pub audit: Mutex<Option<AuditLedger>>,
    pub events_tx: broadcast::Sender<BroadcastEvent>,
    pub resync_tx: broadcast::Sender<(Uuid, ResyncReason)>,
    pub in_flight_handoffs: Mutex<BTreeSet<ItemId>>,
    pub active_peer_conns: Mutex<ActivePeerConnMap>,
}

impl SomadNode {
    /// Initializes a `SomadNode` from validated config and persistent `<state_dir>`.
    pub fn open(
        config: SomadConfig,
        config_base_dir: &Path,
        state_dir: PathBuf,
        engram_override: Option<Arc<dyn EngramConnector>>,
        pairing_failure_delay: Duration,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        ensure_private_dir(&state_dir)?;
        let keys_dir = state_dir.join("keys");
        ensure_private_dir(&keys_dir)?;

        let owner = if config.mode == crate::config::DeploymentMode::Personal {
            Some(load_or_create_owner(&state_dir)?)
        } else {
            None
        };

        let epoch_store = PolicyEpochStore::open_and_bump(&state_dir)?;
        let policy = Arc::new(CompiledPolicy::compile(
            &config,
            owner.as_ref(),
            epoch_store.generation(),
        )?);

        let mut store = EventStore::open(&state_dir)?;
        store.bootstrap_from_config(&config)?;

        let key_path = resolve_path(config_base_dir, &config.host.key_file);
        let signing_key = HostSigningKey::load_or_generate(&key_path)?;

        let cert_path = config.host.tls_cert.as_deref().map_or_else(
            || keys_dir.join("host.der"),
            |p| resolve_path(config_base_dir, p),
        );
        let tls_key_path = config.host.tls_key.as_deref().map_or_else(
            || keys_dir.join("host.pk8"),
            |p| resolve_path(config_base_dir, p),
        );
        let tls_identity =
            HostTlsIdentity::load_or_generate(&cert_path, &tls_key_path, &config.host.name)?;

        let default_role = match config.host.default_device_role {
            DefaultDeviceRole::Observer => ConnectionRole::Observer,
            DefaultDeviceRole::Operator => ConnectionRole::Operator,
        };
        let pairing = PairingRegistry::open(&state_dir, default_role, pairing_failure_delay)?;
        let peers = PeerRegistry::open(&state_dir)?;

        let engram =
            build_engram_connector(&config, config_base_dir, &tls_identity, engram_override)?;

        let audit = if config.audit.enabled {
            let path = config.audit.path.as_deref().map_or_else(
                || state_dir.join("authz-ledger.jsonl"),
                |p| resolve_path(config_base_dir, p),
            );
            Some(AuditLedger::open(
                path,
                config.audit.hash_chained,
                config.audit.log_admissions,
                config.audit.log_denials,
            ))
        } else {
            None
        };

        let (events_tx, _) = broadcast::channel(512);
        let (resync_tx, _) = broadcast::channel(64);

        let live_config = RwLock::new(config.clone());
        Ok(Arc::new(Self {
            state_dir,
            instance_id: Uuid::now_v7().to_string(),
            config,
            live_config,
            policy_reload_lock: Mutex::new(()),
            owner,
            policy: RwLock::new(policy),
            epoch_store: Mutex::new(epoch_store),
            store: RwLock::new(store),
            signing_key,
            tls_identity,
            pairing,
            peers,
            engram,
            executor: Arc::new(DeterministicRunner),
            audit: Mutex::new(audit),
            events_tx,
            resync_tx,
            in_flight_handoffs: Mutex::new(BTreeSet::new()),
            active_peer_conns: Mutex::new(BTreeMap::new()),
        }))
    }

    /// Returns the current host descriptor.
    #[allow(clippy::missing_panics_doc)]
    pub async fn host_descriptors(&self) -> Vec<HostDescriptor> {
        let policy = self.policy.read().await;
        vec![HostDescriptor {
            host_id: HostId::from_uuid(policy.host_id),
            daemon_name: DaemonName::parse(&policy.daemon_name)
                .unwrap_or_else(|_| DaemonName::parse("soma").expect("valid")),
            presence: Presence::Online,
            capabilities: somad_offered_capabilities(),
            last_heartbeat_at: Some(crate::fs_util::now_timestamp()),
        }]
    }

    /// Returns directory-visible bot descriptors honoring `ContactVisibility`.
    pub async fn visible_bot_descriptors(&self, role: &ConnectionRole) -> Vec<BotDescriptor> {
        let policy = self.policy.read().await;
        let host_id = HostId::from_uuid(policy.host_id);
        let mut out = Vec::new();
        for bot in policy.bots_by_slug.values() {
            if !can_list_contact(bot.contact, role) {
                continue;
            }
            let Ok(slug) = AgentSlug::parse(&bot.slug) else {
                continue;
            };
            let Ok(address) =
                QualifiedAddress::parse(&format!("{}@{}", bot.slug, policy.daemon_name))
            else {
                continue;
            };
            out.push(BotDescriptor {
                bot_id: BotId::from_uuid(bot.id),
                slug,
                address,
                display_name: bot.display_name.clone(),
                visibility: bot.contact,
                presence: Presence::Online,
                host_id,
                capabilities: [Capability::SomadCore].into_iter().collect(),
            });
        }
        out
    }

    /// Serves a verified `LocalUnixOwner` or `LocalUnixScoped` stream.
    pub async fn serve_unix_stream<S>(self: Arc<Self>, mut stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut decoder = pre_auth_decoder();
        let hello_res = tokio::time::timeout(
            HANDSHAKE_DEADLINE,
            read_hello_frame(&mut stream, &mut decoder),
        )
        .await;
        let (hello, trailing) = match hello_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                let _ =
                    write_async_frame(&mut stream, &SomadServerFrame::Error(err), MAX_HELLO_BYTES)
                        .await;
                return;
            }
            Err(_) => {
                let err =
                    ErrorFrame::connection(ErrorCode::TimedOut, "handshake deadline exceeded");
                let _ =
                    write_async_frame(&mut stream, &SomadServerFrame::Error(err), MAX_HELLO_BYTES)
                        .await;
                return;
            }
        };

        if let Err(err) = validate_handshake(&hello, ServiceKind::Somad) {
            let _ = write_async_frame(
                &mut stream,
                &SomadServerFrame::Error(ErrorFrame::connection(err.code, err.message)),
                MAX_HELLO_BYTES,
            )
            .await;
            return;
        }

        let conn_ctx = if let Some(ClientAuth::ScopedBearer { agent, .. }) = &hello.auth {
            let policy = self.policy.read().await;
            let bot_uuid = policy
                .bot_by_slug(agent.as_str())
                .map_or_else(Uuid::nil, |b| b.id);
            ConnectionContext {
                trust: TransportTrust::LocalUnixScoped,
                role: ConnectionRole::Agent,
                principal_id: format!("bot:{}", agent.as_str()),
                principal_uuid: bot_uuid,
                scoped_bot: Some(agent.clone()),
                delegators: Vec::new(),
            }
        } else {
            let (pid, puuid) = self.owner_principal_identity().await;
            ConnectionContext {
                trust: TransportTrust::LocalUnixOwner,
                role: ConnectionRole::Operator,
                principal_id: pid,
                principal_uuid: puuid,
                scoped_bot: None,
                delegators: Vec::new(),
            }
        };

        let server_hello = self.build_server_hello(&hello, &conn_ctx, None).await;
        if write_async_frame(
            &mut stream,
            &SomadServerFrame::Hello(server_hello),
            MAX_FRAME_BYTES,
        )
        .await
        .is_err()
        {
            return;
        }
        decoder.set_max_len(MAX_FRAME_BYTES);
        if !trailing.is_empty() && decoder.push(&trailing).is_err() {
            return;
        }
        self.run_authenticated_loop(stream, decoder, conn_ctx).await;
    }

    /// Serves a TLS 1.3 `PairedTls` stream.
    #[allow(clippy::too_many_lines)]
    pub async fn serve_paired_tls_stream<S>(self: Arc<Self>, mut stream: S, peer_ip: IpAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut decoder = pre_auth_decoder();
        let hello_res = tokio::time::timeout(
            HANDSHAKE_DEADLINE,
            read_hello_frame(&mut stream, &mut decoder),
        )
        .await;
        let (hello, trailing) = match hello_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                let _ =
                    write_async_frame(&mut stream, &SomadServerFrame::Error(err), MAX_HELLO_BYTES)
                        .await;
                return;
            }
            Err(_) => {
                let err =
                    ErrorFrame::connection(ErrorCode::TimedOut, "handshake deadline exceeded");
                let _ =
                    write_async_frame(&mut stream, &SomadServerFrame::Error(err), MAX_HELLO_BYTES)
                        .await;
                return;
            }
        };

        if let Err(err) = validate_handshake(&hello, ServiceKind::Somad) {
            let _ = write_async_frame(
                &mut stream,
                &SomadServerFrame::Error(ErrorFrame::connection(err.code, err.message)),
                MAX_HELLO_BYTES,
            )
            .await;
            return;
        }

        let (conn_ctx, paired_reply) = match &hello.auth {
            Some(ClientAuth::Pair { proof, device_name }) => {
                match self
                    .pairing
                    .redeem_proof(peer_ip, device_name, proof, &self.tls_identity.cert_sha256)
                    .await
                {
                    Ok((device_id, bearer_token, server_proof, role)) => {
                        let (_, owner_uuid) = self.owner_principal_identity().await;
                        let ctx = ConnectionContext {
                            trust: TransportTrust::PairedTls,
                            role,
                            principal_id: format!("device:{device_id}"),
                            principal_uuid: owner_uuid,
                            scoped_bot: None,
                            delegators: Vec::new(),
                        };
                        let paired = PairedDevice {
                            device_id,
                            bearer_token,
                            server_proof,
                            tls_fingerprint: self.tls_identity.fingerprint.clone(),
                        };
                        (ctx, Some(paired))
                    }
                    Err(msg) => {
                        let err = ErrorFrame::connection(ErrorCode::InvalidPairingCode, msg);
                        let _ = write_async_frame(
                            &mut stream,
                            &SomadServerFrame::Error(err),
                            MAX_HELLO_BYTES,
                        )
                        .await;
                        return;
                    }
                }
            }
            Some(ClientAuth::Bearer { token }) => {
                let Some(record) = self.pairing.authenticate_token(token).await else {
                    let err = ErrorFrame::connection(
                        ErrorCode::Unauthenticated,
                        "invalid paired device bearer token",
                    );
                    let _ = write_async_frame(
                        &mut stream,
                        &SomadServerFrame::Error(err),
                        MAX_HELLO_BYTES,
                    )
                    .await;
                    return;
                };
                let (_, owner_uuid) = self.owner_principal_identity().await;
                (
                    ConnectionContext {
                        trust: TransportTrust::PairedTls,
                        role: record.role,
                        principal_id: format!("device:{}", record.device_id),
                        principal_uuid: owner_uuid,
                        scoped_bot: None,
                        delegators: Vec::new(),
                    },
                    None,
                )
            }
            _ => {
                let err = ErrorFrame::connection(
                    ErrorCode::Unauthenticated,
                    "PairedTls requires Pair or Bearer auth in ClientHello",
                );
                let _ =
                    write_async_frame(&mut stream, &SomadServerFrame::Error(err), MAX_HELLO_BYTES)
                        .await;
                return;
            }
        };

        let server_hello = self
            .build_server_hello(&hello, &conn_ctx, paired_reply)
            .await;
        if write_async_frame(
            &mut stream,
            &SomadServerFrame::Hello(server_hello),
            MAX_FRAME_BYTES,
        )
        .await
        .is_err()
        {
            return;
        }
        decoder.set_max_len(MAX_FRAME_BYTES);
        if !trailing.is_empty() && decoder.push(&trailing).is_err() {
            return;
        }
        self.run_authenticated_loop(stream, decoder, conn_ctx).await;
    }

    async fn owner_principal_identity(&self) -> (String, Uuid) {
        if let Some(owner) = &self.owner {
            return ("human:owner".to_owned(), owner.owner_id);
        }
        let policy = self.policy.read().await;
        if let Some((id, slug)) = policy.humans_by_id.iter().next() {
            return (format!("human:{slug}"), *id);
        }
        ("human:owner".to_owned(), Uuid::nil())
    }

    async fn build_server_hello(
        &self,
        hello: &ClientHello,
        ctx: &ConnectionContext,
        paired: Option<PairedDevice>,
    ) -> ServerHello {
        let offered = somad_offered_capabilities();
        let negotiated = negotiate_capabilities(&hello.requested_capabilities, &offered);
        let policy = self.policy.read().await;
        let (log_id, high_water) = {
            let store = self.store.read().await;
            (store.log_id(), store.high_water())
        };
        ServerHello {
            wire_version: WIRE_MAJOR,
            protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
            service: ServiceKind::Somad,
            server: ServerIdentity {
                host_id: HostId::from_uuid(policy.host_id),
                server_name: DaemonName::parse(&policy.daemon_name)
                    .unwrap_or_else(|_| DaemonName::parse("soma").expect("valid")),
                instance_id: self.instance_id.clone(),
            },
            log_id,
            high_water,
            role: ctx.role.clone(),
            visibility: VisibilityGrantSummary {
                principal_id: ctx.principal_id.clone(),
                mounted_docs: false,
                allowed_minds: BTreeSet::new(),
            },
            capabilities: negotiated,
            limits: FrameLimits {
                max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).unwrap_or(u32::MAX),
                heartbeat_ms: DEFAULT_HEARTBEAT_MS,
            },
            paired,
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn run_authenticated_loop<S>(
        self: Arc<Self>,
        mut stream: S,
        mut decoder: synapse::framing::FrameDecoder,
        ctx: ConnectionContext,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        struct ActiveSub {
            target: SomadSubscriptionTarget,
            stream_cursor: Option<Sequence>,
            credits: CreditWindow,
        }
        let mut subs: BTreeMap<SubscriptionId, ActiveSub> = BTreeMap::new();
        let mut next_sub_id = 1u64;
        let mut events_rx = self.events_tx.subscribe();
        let mut resync_rx = self.resync_tx.subscribe();
        let mut buf = [0u8; 8192];

        loop {
            tokio::select! {
                read_res = stream.read(&mut buf) => {
                    let n = match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if let Err(err) = decoder.push(&buf[..n]) {
                        let _ = write_async_frame(
                            &mut stream,
                            &SomadServerFrame::Error(crate::transport::frame_err_to_wire(err)),
                            MAX_FRAME_BYTES,
                        ).await;
                        break;
                    }
                    loop {
                        let frame_opt = match decoder.try_next::<SomadClientFrame>() {
                            Ok(f) => f,
                            Err(err) => {
                                let _ = write_async_frame(
                                    &mut stream,
                                    &SomadServerFrame::Error(crate::transport::frame_err_to_wire(err)),
                                    MAX_FRAME_BYTES,
                                ).await;
                                return;
                            }
                        };
                        let Some(frame) = frame_opt else { break };
                        match frame {
                            SomadClientFrame::Hello(_) => {
                                let err = ErrorFrame::connection(
                                    ErrorCode::Malformed,
                                    "unexpected duplicate ClientHello",
                                );
                                let _ = write_async_frame(&mut stream, &SomadServerFrame::Error(err), MAX_FRAME_BYTES).await;
                                return;
                            }
                            SomadClientFrame::Ping(p) => {
                                let _ = write_async_frame(
                                    &mut stream,
                                    &SomadServerFrame::Pong(PongFrame { nonce: p.nonce }),
                                    MAX_FRAME_BYTES,
                                ).await;
                            }
                            SomadClientFrame::Pong(_) => {}
                            SomadClientFrame::GrantCredits { subscription_id, credits } => {
                                if let Some(sub) = subs.get_mut(&subscription_id) {
                                    let _ = sub.credits.grant(credits);
                                }
                            }
                            SomadClientFrame::Unsubscribe { id, subscription_id } => {
                                subs.remove(&subscription_id);
                                let _ = write_async_frame(
                                    &mut stream,
                                    &SomadServerFrame::Unsubscribed {
                                        id,
                                        ack: UnsubscribedAck { subscription_id },
                                    },
                                    MAX_FRAME_BYTES,
                                ).await;
                            }
                            SomadClientFrame::Subscribe(req) => {
                                let sub_id = SubscriptionId(next_sub_id);
                                next_sub_id += 1;
                                let target = req.target.clone();
                                let initial_credits = req.initial_credits;
                                match self.handle_subscribe(
                                    &mut stream,
                                    &ctx,
                                    sub_id,
                                    req,
                                ).await {
                                    Ok(cursor) => {
                                        subs.insert(
                                            sub_id,
                                            ActiveSub {
                                                target,
                                                stream_cursor: cursor,
                                                credits: CreditWindow::new(initial_credits),
                                            },
                                        );
                                    }
                                    Err(err_frame) => {
                                        let _ = write_async_frame(&mut stream, &SomadServerFrame::Error(err_frame), MAX_FRAME_BYTES).await;
                                    }
                                }
                            }
                            SomadClientFrame::Request(env) => {
                                match self.handle_request(&ctx, env.id, env.body).await {
                                    Ok((resp, delta_frames)) => {
                                        let _ = write_async_frame(
                                            &mut stream,
                                            &SomadServerFrame::Response(ResponseEnvelope {
                                                id: env.id,
                                                body: resp,
                                            }),
                                            MAX_FRAME_BYTES,
                                        ).await;
                                        for (thread_id, turn_id, item_id, chunks) in delta_frames {
                                            for (&sid, sub) in &mut subs {
                                                if sub.target == (SomadSubscriptionTarget::Thread { thread_id }) {
                                                    for (idx, text_delta) in chunks.iter().enumerate() {
                                                        if !sub.credits.try_consume_delta() {
                                                            break;
                                                        }
                                                        let delta = SomadServerFrame::TurnDelta(TurnDeltaFrame {
                                                            subscription_id: sid,
                                                            thread_id,
                                                            turn_id,
                                                            item_id,
                                                            chunk_index: u32::try_from(idx).unwrap_or(u32::MAX),
                                                            text_delta: text_delta.clone(),
                                                        });
                                                        let _ = write_async_frame(&mut stream, &delta, MAX_FRAME_BYTES).await;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(err_frame) => {
                                        let _ = write_async_frame(
                                            &mut stream,
                                            &SomadServerFrame::Error(err_frame),
                                            MAX_FRAME_BYTES,
                                        ).await;
                                    }
                                }
                            }
                        }
                    }
                }
                evt_res = events_rx.recv() => {
                    let Ok(evt) = evt_res else { continue };
                    let policy = self.policy.read().await.clone();
                    let actor = Self::caller_auth_principal(&policy, &ctx);
                    let mut out_frames = Vec::new();
                    let mut revoked_subs = Vec::new();
                    {
                        let store = self.store.read().await;
                        for (&sub_id, sub) in &mut subs {
                            if !evt.target_hint.matches(&sub.target) {
                                continue;
                            }
                            if !Self::is_target_authorized(&policy, &ctx, &actor, &store, &sub.target) {
                                revoked_subs.push(sub_id);
                                continue;
                            }
                            if evt.peer_tainted && !can_read_peer_tainted_thread(true, &ctx.role, false) {
                                continue;
                            }
                            if let Some(target_principal) = evt.inbox_principal
                                && target_principal != ctx.principal_uuid
                            {
                                continue;
                            }
                            let previous = sub.stream_cursor;
                            if previous.is_some_and(|p| evt.sequence <= p) {
                                continue;
                            }
                            sub.stream_cursor = Some(evt.sequence);
                            let event_body = match &evt.event {
                                synapse::somad::SomadEvent::ProjectUpdated { project } => {
                                    synapse::somad::SomadEvent::ProjectUpdated {
                                        project: Self::decorate_project_for_caller(
                                            &policy, &ctx, &actor, &store, project,
                                        ),
                                    }
                                }
                                other => other.clone(),
                            };
                            out_frames.push(SomadServerFrame::Event(EventEnvelope {
                                subscription_id: sub_id,
                                previous,
                                sequence: evt.sequence,
                                body: event_body,
                            }));
                        }
                    }
                    for sub_id in revoked_subs {
                        subs.remove(&sub_id);
                    }
                    for frame in out_frames {
                        if write_async_frame(&mut stream, &frame, MAX_FRAME_BYTES).await.is_err() {
                            return;
                        }
                    }
                }
                resync_res = resync_rx.recv() => {
                    let Ok((_enrollment_id, reason)) = resync_res else { continue };
                    let policy = self.policy.read().await.clone();
                    let actor = Self::caller_auth_principal(&policy, &ctx);
                    let (hw, sub_ids) = {
                        let store = self.store.read().await;
                        let hw = store.high_water();
                        let sub_ids: Vec<(SubscriptionId, bool)> = subs
                            .iter()
                            .map(|(&sub_id, sub)| {
                                let still_ok = reason != ResyncReason::VisibilityRevoked
                                    || Self::is_target_authorized(
                                        &policy,
                                        &ctx,
                                        &actor,
                                        &store,
                                        &sub.target,
                                    );
                                (sub_id, still_ok)
                            })
                            .collect();
                        (hw, sub_ids)
                    };
                    for (sub_id, still_ok) in sub_ids {
                        let frame = SomadServerFrame::Resync(ResyncFrame {
                            subscription_id: sub_id,
                            reason,
                            high_water: hw,
                        });
                        let _ = write_async_frame(&mut stream, &frame, MAX_FRAME_BYTES).await;
                        if !still_ok {
                            subs.remove(&sub_id);
                        }
                    }
                }
            }
        }
    }

    async fn handle_subscribe<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        ctx: &ConnectionContext,
        subscription_id: SubscriptionId,
        req: SomadSubscribeRequest,
    ) -> Result<Option<Sequence>, ErrorFrame> {
        let hosts = self.host_descriptors().await;
        let bots = self.visible_bot_descriptors(&ctx.role).await;
        let include_peer_tainted = can_read_peer_tainted_thread(true, &ctx.role, false);

        let policy = self.policy.read().await.clone();
        let actor = Self::caller_auth_principal(&policy, ctx);
        let store = self.store.read().await;
        let hw = store.high_water();
        let min_retained = store.retained_events().front().map(|e| e.sequence);

        let is_visible = Self::is_target_authorized(&policy, ctx, &actor, &store, &req.target);
        let plan = evaluate_server_resume(req.after, min_retained, hw, is_visible);
        match plan {
            ServerResumePlan::NotFound => Err(ErrorFrame::request(
                req.id,
                ErrorCode::NotFound,
                "subscription target not found",
                false,
            )),
            ServerResumePlan::ReplayAfter(cursor) => {
                let ack = SomadServerFrame::Subscribed {
                    id: req.id,
                    ack: SubscribedAck {
                        subscription_id,
                        resumed: true,
                    },
                };
                let _ = write_async_frame(stream, &ack, MAX_FRAME_BYTES).await;
                let mut prev = Some(cursor);
                for evt in store.retained_events() {
                    if evt.sequence <= cursor || !evt.target_hint.matches(&req.target) {
                        continue;
                    }
                    if evt.peer_tainted && !include_peer_tainted {
                        continue;
                    }
                    let frame = SomadServerFrame::Event(EventEnvelope {
                        subscription_id,
                        previous: prev,
                        sequence: evt.sequence,
                        body: evt.event.clone(),
                    });
                    prev = Some(evt.sequence);
                    let _ = write_async_frame(stream, &frame, MAX_FRAME_BYTES).await;
                }
                Ok(prev)
            }
            ServerResumePlan::SnapshotAt { snapshot_at, .. } => {
                let mut snapshot = store
                    .build_snapshot(
                        &req.target,
                        hosts,
                        bots,
                        ctx.principal_uuid,
                        include_peer_tainted,
                    )
                    .map_err(|code| ErrorFrame::request(req.id, code, "snapshot failed", false))?;
                match &mut snapshot {
                    SomadSnapshot::Workspace { projects, .. } => {
                        projects.retain(|p| {
                            policy.can_view_project(
                                p.workspace_id,
                                p.project_id,
                                &actor,
                                &ctx.delegators,
                            )
                        });
                        for p in projects.iter_mut() {
                            *p = Self::decorate_project_for_caller(&policy, ctx, &actor, &store, p);
                        }
                    }
                    SomadSnapshot::Project { project, .. } => {
                        *project = Self::decorate_project_for_caller(
                            &policy, ctx, &actor, &store, project,
                        );
                    }
                    _ => {}
                }
                let ack = SomadServerFrame::Subscribed {
                    id: req.id,
                    ack: SubscribedAck {
                        subscription_id,
                        resumed: false,
                    },
                };
                let _ = write_async_frame(stream, &ack, MAX_FRAME_BYTES).await;
                let snap_frame = SomadServerFrame::Snapshot(SnapshotEnvelope {
                    subscription_id,
                    at_sequence: snapshot_at,
                    body: snapshot,
                });
                let _ = write_async_frame(stream, &snap_frame, MAX_FRAME_BYTES).await;
                Ok(snapshot_at)
            }
        }
    }

    /// Dispatches a single authenticated `SomadRequest` under an explicit `ConnectionContext`
    /// (used to exercise delegated `actor ∩ delegator` request paths directly).
    pub async fn request_with_context(
        &self,
        ctx: &ConnectionContext,
        id: RequestId,
        req: SomadRequest,
    ) -> Result<SomadResponse, ErrorFrame> {
        self.handle_request(ctx, id, req)
            .await
            .map(|(resp, _)| resp)
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_request(
        &self,
        ctx: &ConnectionContext,
        id: RequestId,
        req: SomadRequest,
    ) -> Result<(SomadResponse, Vec<(ThreadId, TurnId, ItemId, Vec<String>)>), ErrorFrame> {
        let map_err = |code: ErrorCode, msg: &str| ErrorFrame::request(id, code, msg, false);
        let policy = self.policy.read().await.clone();
        // Full canonical request digest prevents CommandId collisions across any altered field.
        let full_digest =
            sha256_hex(&serde_json::to_vec(&req).map_err(|_| {
                map_err(ErrorCode::Internal, "request digest serialization failed")
            })?);

        match req {
            SomadRequest::ListHosts => Ok((
                SomadResponse::Hosts {
                    hosts: self.host_descriptors().await,
                },
                Vec::new(),
            )),
            SomadRequest::ListBots => Ok((
                SomadResponse::Bots {
                    bots: self.visible_bot_descriptors(&ctx.role).await,
                },
                Vec::new(),
            )),
            SomadRequest::ResolveBot { query } => {
                let Some(bot) = policy.visible_bot_for_resolve(&query, &ctx.role) else {
                    return Err(map_err(ErrorCode::NotFound, "bot not found"));
                };
                let slug = AgentSlug::parse(&bot.slug)
                    .map_err(|_| map_err(ErrorCode::Malformed, "invalid slug"))?;
                let address =
                    QualifiedAddress::parse(&format!("{}@{}", bot.slug, policy.daemon_name))
                        .map_err(|_| map_err(ErrorCode::Malformed, "invalid address"))?;
                Ok((
                    SomadResponse::Bot {
                        bot: BotDescriptor {
                            bot_id: BotId::from_uuid(bot.id),
                            slug,
                            address,
                            display_name: bot.display_name.clone(),
                            visibility: bot.contact,
                            presence: Presence::Online,
                            host_id: HostId::from_uuid(policy.host_id),
                            capabilities: [Capability::SomadCore].into_iter().collect(),
                        },
                    },
                    Vec::new(),
                ))
            }
            SomadRequest::ListWorkspaces => {
                let actor = Self::caller_auth_principal(&policy, ctx);
                let store = self.store.read().await;
                let workspaces = store
                    .state()
                    .workspaces
                    .values()
                    .filter(|w| policy.can_view_workspace(w.workspace_id, &actor, &ctx.delegators))
                    .cloned()
                    .collect();
                Ok((SomadResponse::Workspaces { workspaces }, Vec::new()))
            }
            SomadRequest::ListProjects { workspace_id } => {
                let actor = Self::caller_auth_principal(&policy, ctx);
                if !policy.can_view_workspace(workspace_id, &actor, &ctx.delegators) {
                    return Err(map_err(ErrorCode::NotFound, "workspace not found"));
                }
                let store = self.store.read().await;
                let projects = store
                    .state()
                    .projects
                    .values()
                    .filter(|p| {
                        p.workspace_id == workspace_id
                            && policy.can_view_project(
                                workspace_id,
                                p.project_id,
                                &actor,
                                &ctx.delegators,
                            )
                    })
                    .map(|p| Self::decorate_project_for_caller(&policy, ctx, &actor, &store, p))
                    .collect();
                Ok((SomadResponse::Projects { projects }, Vec::new()))
            }
            SomadRequest::ResolveProjectChat { project_id } => {
                let actor = Self::caller_auth_principal(&policy, ctx);
                let mut store = self.store.write().await;
                let project = store
                    .state()
                    .projects
                    .get(&project_id)
                    .cloned()
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "project not found"))?;
                if !policy.can_view_project(
                    project.workspace_id,
                    project_id,
                    &actor,
                    &ctx.delegators,
                ) {
                    return Err(map_err(ErrorCode::NotFound, "project not found"));
                }
                let Some(binding) =
                    Self::compute_project_chat_binding(&policy, ctx, &actor, &store, &project)
                else {
                    return Ok((
                        SomadResponse::ProjectChat {
                            project_id,
                            binding: None,
                            session: None,
                        },
                        Vec::new(),
                    ));
                };
                let title = format!("{} · {}", project.name, binding.lead_display_name);
                let session = store
                    .ensure_project_chat_session(
                        binding.session_id,
                        binding.thread_id,
                        binding.workspace_id,
                        binding.project_id,
                        binding.lead_bot_id,
                        title,
                        ctx.principal_uuid,
                    )
                    .map_err(|c| map_err(c, "failed to persist project chat session"))?;
                Ok((
                    SomadResponse::ProjectChat {
                        project_id,
                        binding: Some(binding),
                        session: Some(session),
                    },
                    Vec::new(),
                ))
            }
            SomadRequest::GetWorkflow { project_id } => {
                let store = self.store.read().await;
                let wf = store
                    .state()
                    .workflows
                    .get(&project_id)
                    .cloned()
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "workflow not found"))?;
                Ok((SomadResponse::Workflow { workflow: wf }, Vec::new()))
            }
            SomadRequest::PreviewTransition {
                issue_id,
                to_status,
            } => {
                let store = self.store.read().await;
                let preview = store
                    .preview_transition(issue_id, &to_status)
                    .map_err(|c| map_err(c, "cannot preview transition"))?;
                Ok((SomadResponse::TransitionPreview { preview }, Vec::new()))
            }
            SomadRequest::GetIssue { issue_id } => {
                let store = self.store.read().await;
                let issue = store
                    .state()
                    .issues
                    .get(&issue_id)
                    .cloned()
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "issue not found"))?;
                Ok((SomadResponse::Issue { issue }, Vec::new()))
            }
            SomadRequest::CreateIssue {
                command_id,
                project_id,
                title,
                description,
                priority,
                parent_id,
                stage,
            } => {
                let mut store = self.store.write().await;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let (issue, _) = store
                    .create_issue_with_command(
                        project_id,
                        title,
                        description,
                        priority,
                        parent_id,
                        stage,
                        ctx.principal_uuid,
                        command_id,
                        full_digest,
                    )
                    .map_err(|c| map_err(c, "create issue failed"))?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                let resp = SomadResponse::Issue { issue };
                Ok((resp, Vec::new()))
            }
            SomadRequest::TransitionIssue {
                command_id,
                issue_id,
                base_revision,
                to_status,
            } => {
                let mut store = self.store.write().await;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let (issue, auto_run, _) = store
                    .transition_issue_with_command_and_host(
                        issue_id,
                        base_revision,
                        &to_status,
                        Some((ctx.principal_uuid, command_id, full_digest)),
                        Some(HostId::from_uuid(policy.host_id)),
                    )
                    .map_err(|c| map_err(c, "transition failed"))?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                let resp = SomadResponse::Issue { issue };
                drop(store);
                if let Some(run) = auto_run {
                    let _ = self
                        .execute_and_finish_run(run.run_id, issue_id, run.bot_id)
                        .await;
                }
                Ok((resp, Vec::new()))
            }
            SomadRequest::AddComment {
                command_id,
                issue_id,
                parent_comment_id,
                body,
                actions,
            } => {
                let mut store = self.store.write().await;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let humans_by_slug: BTreeMap<String, Uuid> = policy
                    .humans_by_id
                    .iter()
                    .map(|(uid, slug)| (slug.clone(), *uid))
                    .collect();
                let origin = EventStore::local_human_origin(
                    &policy.daemon_name,
                    &ctx.principal_id,
                    ctx.principal_uuid,
                );
                let (comment, _) = store
                    .add_comment_with_command(
                        issue_id,
                        parent_comment_id,
                        origin,
                        &body,
                        actions,
                        &humans_by_slug,
                        Some((ctx.principal_uuid, command_id, full_digest)),
                    )
                    .map_err(|c| map_err(c, "add comment failed"))?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                let resp = SomadResponse::Comment { comment };
                Ok((resp, Vec::new()))
            }
            SomadRequest::StartRun {
                command_id,
                issue_id,
                bot_id,
            } => {
                // Enforce OBO effective scope & internal-bot isolation before starting a run.
                let target_bot = policy
                    .bot_by_id(bot_id)
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "bot not found"))?;
                let caller = if let Some(ref slug) = ctx.scoped_bot {
                    let caller_bot = policy
                        .bot_by_slug(slug.as_str())
                        .ok_or_else(|| map_err(ErrorCode::Forbidden, "unknown caller bot"))?;
                    crate::authz::check_internal_bot_route(
                        &policy,
                        caller_bot,
                        target_bot,
                        synapse::somad::HandoffDirection::Downward,
                    )
                    .map_err(|c| map_err(c, "internal bot route denied"))?;
                    AuthPrincipal::local_bot(policy.host_id, caller_bot.id)
                } else {
                    AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid)
                };
                let auth_ctx = AuthContext {
                    actor: AuthPrincipal::local_bot(policy.host_id, target_bot.id),
                    delegators: vec![caller],
                    channel_viewers: [caller].into_iter().collect(),
                    workspace_id: None,
                    peer_ceiling: None,
                    hops: 0,
                    worker_depth: 0,
                    workers_spawned: 0,
                    active_handoff_ancestors: vec![target_bot.id],
                    policy_generation: policy.policy_generation,
                };
                let scope = evaluate_effective_scope(
                    &policy,
                    &auth_ctx,
                    &target_bot.slug,
                    &[],
                    Some("start_run"),
                );
                if scope.tier < crate::config::BotCapTier::Act {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "insufficient effective tier to start bot run",
                    ));
                }
                // Check command idempotency and existing approval holds BEFORE creating a new hold.
                let mut store = self.store.write().await;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    if let SomadResponse::Run { run } = &cached
                        && let Some(latest) = store.state().runs.get(&run.run_id)
                    {
                        return Ok((
                            SomadResponse::Run {
                                run: latest.clone(),
                            },
                            Vec::new(),
                        ));
                    }
                    return Ok((cached, Vec::new()));
                }
                if scope.ask_before_required {
                    if let Some(existing) =
                        store.find_approval_by_payload(&full_digest, policy.policy_generation)
                    {
                        match existing.state {
                            synapse::somad::ApprovalState::Pending => {
                                return Err(map_err(
                                    ErrorCode::Forbidden,
                                    &format!("approval required: {}", existing.approval_id),
                                ));
                            }
                            synapse::somad::ApprovalState::Denied
                            | synapse::somad::ApprovalState::Expired => {
                                return Err(map_err(
                                    ErrorCode::Forbidden,
                                    &format!("approval denied: {}", existing.approval_id),
                                ));
                            }
                            synapse::somad::ApprovalState::Approved => {}
                        }
                    } else {
                        let approval_id = synapse::ids::ApprovalId::new_v4();
                        let record = synapse::somad::ApprovalRecord {
                            approval_id,
                            requester: QualifiedAddress::parse(&format!(
                                "{}@{}",
                                target_bot.slug, policy.daemon_name
                            ))
                            .map_err(|_| {
                                map_err(ErrorCode::Malformed, "invalid requester address")
                            })?,
                            host_id: HostId::from_uuid(policy.host_id),
                            requested_action: "start_run".to_owned(),
                            scope: format!("issue:{issue_id}"),
                            consequences: format!("Start bot run for {}", target_bot.slug),
                            state: synapse::somad::ApprovalState::Pending,
                            revision: 1,
                            expires_at: crate::fs_util::format_unix_secs(
                                crate::fs_util::now_unix_secs() + 300,
                            ),
                        };
                        let meta = crate::store::ApprovalMeta {
                            target_bot_slug: target_bot.slug.clone(),
                            payload_sha256: full_digest.clone(),
                            policy_generation: policy.policy_generation,
                            required_approver_circles: Vec::new(),
                            held_run: Some(crate::store::HeldRun {
                                issue_id,
                                bot_id,
                                principal: ctx.principal_uuid,
                                command_id,
                                request_digest: full_digest.clone(),
                            }),
                        };
                        let _ = store.create_approval(record, meta);
                        for evt in store.drain_broadcasts() {
                            let _ = self.events_tx.send(evt);
                        }
                        return Err(map_err(
                            ErrorCode::Forbidden,
                            &format!("approval required: {approval_id}"),
                        ));
                    }
                }
                let (run, _) = store
                    .start_run_with_command(
                        issue_id,
                        bot_id,
                        HostId::from_uuid(policy.host_id),
                        ctx.principal_uuid,
                        command_id,
                        full_digest.clone(),
                    )
                    .map_err(|c| map_err(c, "start run failed"))?;
                let run_id = run.run_id;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);

                let run = self
                    .execute_and_finish_run_with_command(
                        run_id,
                        issue_id,
                        bot_id,
                        Some((ctx.principal_uuid, command_id, full_digest)),
                    )
                    .await
                    .map_err(|c| map_err(c, "finish run failed"))?;
                let resp = SomadResponse::Run { run };
                Ok((resp, Vec::new()))
            }
            SomadRequest::CancelRun { command_id, run_id } => {
                let mut store = self.store.write().await;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let run = store
                    .finish_run(run_id, synapse::somad::RunState::Cancelled)
                    .map_err(|c| map_err(c, "cancel run failed"))?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                let resp = SomadResponse::Run { run };
                store
                    .record_command(ctx.principal_uuid, command_id, full_digest, resp.clone())
                    .map_err(|_| map_err(ErrorCode::Internal, "command record persist failed"))?;
                Ok((resp, Vec::new()))
            }
            SomadRequest::CreatePeerHandoff {
                command_id,
                direction,
                to,
                issue_id,
            } => {
                // Check command idempotency FIRST so identical retries never fail cycle checks.
                let (persisted_hops, mut persisted_ancestors) = {
                    let store = self.store.read().await;
                    if let Some(cached) = store
                        .check_command(ctx.principal_uuid, command_id, &full_digest)
                        .map_err(|c| map_err(c, "command id check failed"))?
                    {
                        return Ok((cached, Vec::new()));
                    }
                    store.issue_hop_state(issue_id)
                };
                let mut next_hop_state: Option<(u8, Vec<Uuid>)> = None;

                // Enforce directional/internal/hop policy before creating any handoff record.
                if let Some(ref slug) = ctx.scoped_bot {
                    let caller_bot = policy
                        .bot_by_slug(slug.as_str())
                        .ok_or_else(|| map_err(ErrorCode::Forbidden, "unknown caller bot"))?;
                    if !persisted_ancestors.contains(&caller_bot.id) {
                        persisted_ancestors.push(caller_bot.id);
                    }
                    if direction != synapse::somad::HandoffDirection::CrossServer {
                        let target_bot = policy
                            .bot_by_slug(to.name())
                            .ok_or_else(|| map_err(ErrorCode::NotFound, "target bot not found"))?;
                        crate::authz::check_internal_bot_route(
                            &policy, caller_bot, target_bot, direction,
                        )
                        .map_err(|c| map_err(c, "directional bot route denied"))?;
                        let base_ctx = AuthContext {
                            actor: AuthPrincipal::local_bot(policy.host_id, caller_bot.id),
                            delegators: vec![AuthPrincipal::local_bot(
                                policy.host_id,
                                caller_bot.id,
                            )],
                            channel_viewers: [AuthPrincipal::local_bot(
                                policy.host_id,
                                caller_bot.id,
                            )]
                            .into_iter()
                            .collect(),
                            workspace_id: None,
                            peer_ceiling: None,
                            hops: persisted_hops,
                            worker_depth: 0,
                            workers_spawned: 0,
                            active_handoff_ancestors: persisted_ancestors,
                            policy_generation: policy.policy_generation,
                        };
                        let advanced = crate::authz::advance_hop_context(
                            &policy,
                            &base_ctx,
                            Some(&caller_bot.slug),
                            target_bot.id,
                            false,
                            None,
                        )
                        .map_err(|c| map_err(c, "hop limit or cycle check failed"))?;
                        next_hop_state = Some((advanced.hops, advanced.active_handoff_ancestors));
                    } else if let Some(peer_alias) = policy
                        .peers_by_alias
                        .iter()
                        .find(|(_, p)| p.daemon_name == to.daemon())
                        .map(|(a, _)| a.clone())
                    {
                        let peer = &policy.peers_by_alias[&peer_alias];
                        let remote_id = peer
                            .outbound_grants
                            .iter()
                            .find_map(|g| {
                                g.remote_target_ids
                                    .iter()
                                    .find(|(_, addr)| addr.as_str() == to.as_str())
                                    .map(|(id, _)| *id)
                            })
                            .ok_or_else(|| {
                                map_err(ErrorCode::Forbidden, "no outbound grant for remote target")
                            })?;
                        let next_hops = persisted_hops
                            .checked_add(1)
                            .ok_or_else(|| map_err(ErrorCode::Forbidden, "hop overflow"))?;
                        crate::authz::evaluate_outbound_peer_grant(
                            &policy,
                            &peer_alias,
                            &AuthPrincipal::local_bot(policy.host_id, caller_bot.id),
                            &caller_bot.slug,
                            remote_id,
                            crate::config::PeerAction::HandOff,
                            next_hops,
                            crate::fs_util::now_unix_secs(),
                        )
                        .map_err(|c| map_err(c, "outbound peer grant denied"))?;
                        next_hop_state = Some((next_hops, persisted_ancestors));
                    } else {
                        return Err(map_err(ErrorCode::Forbidden, "unknown peer daemon"));
                    }
                } else if direction == synapse::somad::HandoffDirection::CrossServer {
                    let Some(peer) = policy
                        .peers_by_alias
                        .values()
                        .find(|p| p.daemon_name == to.daemon())
                    else {
                        return Err(map_err(ErrorCode::Forbidden, "unknown peer daemon"));
                    };
                    if !peer.outbound_grants.iter().any(|g| {
                        g.remote_target_ids
                            .values()
                            .any(|a| a.as_str() == to.as_str())
                    }) {
                        return Err(map_err(
                            ErrorCode::Forbidden,
                            "no outbound grant for remote target",
                        ));
                    }
                }

                let mut store = self.store.write().await;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let from = QualifiedAddress::parse(&format!(
                    "{}@{}",
                    ctx.principal_id.split(':').next_back().unwrap_or("owner"),
                    policy.daemon_name
                ))
                .map_err(|_| map_err(ErrorCode::Malformed, "invalid from address"))?;
                let origin = EventStore::local_human_origin(
                    &policy.daemon_name,
                    &ctx.principal_id,
                    ctx.principal_uuid,
                );
                let handoff = store
                    .create_peer_handoff_with_command(
                        direction,
                        from,
                        to,
                        issue_id,
                        origin,
                        next_hop_state,
                        (ctx.principal_uuid, command_id, full_digest),
                    )
                    .map_err(|c| map_err(c, "create handoff failed"))?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                let resp = SomadResponse::PeerHandoff { handoff };
                Ok((resp, Vec::new()))
            }
            SomadRequest::ReviewPeerHandoff {
                command_id,
                handoff_id,
                challenge_id,
                accept,
            } => {
                if !can_perform_operator_action(
                    ctx.trust,
                    &ctx.role,
                    PrivilegedOperatorAction::PeerReviewOrRevoke,
                ) {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "ReviewPeerHandoff requires LocalUnixOwner",
                    ));
                }
                // Check command cache and reserve durable delivery state before any network I/O.
                #[allow(clippy::items_after_statements)]
                enum ReviewPrep {
                    Cached(Box<SomadResponse>),
                    CommitLocal,
                    DeliverOutbound(
                        Box<(
                            synapse::somad::PeerHandoffRecord,
                            crate::authz::CompiledPeer,
                            Uuid,
                            u8,
                        )>,
                    ),
                }
                let prep = {
                    let mut store = self.store.write().await;
                    if let Some(cached) = store
                        .check_command(ctx.principal_uuid, command_id, &full_digest)
                        .map_err(|c| map_err(c, "command id check failed"))?
                    {
                        ReviewPrep::Cached(Box::new(cached))
                    } else {
                        let h = store
                            .state()
                            .peer_handoffs
                            .get(&handoff_id)
                            .cloned()
                            .ok_or_else(|| map_err(ErrorCode::NotFound, "handoff not found"))?;
                        if h.status != synapse::somad::HandoffStatus::PendingReview {
                            return Err(map_err(
                                ErrorCode::RevisionConflict,
                                "handoff is no longer pending review",
                            ));
                        }
                        if h.review_challenge_id.as_deref() != Some(challenge_id.as_str()) {
                            return Err(map_err(
                                ErrorCode::Forbidden,
                                "invalid review challenge id",
                            ));
                        }
                        if accept && h.direction == synapse::somad::HandoffDirection::CrossServer {
                            let peer = policy
                                .peers_by_alias
                                .values()
                                .find(|p| p.daemon_name == h.to.daemon())
                                .cloned()
                                .ok_or_else(|| {
                                    map_err(ErrorCode::Forbidden, "target peer is not enrolled")
                                })?;
                            let send_command_id =
                                store.reserve_handoff_delivery(handoff_id).map_err(|_| {
                                    map_err(ErrorCode::Internal, "delivery reserve failed")
                                })?;
                            let hops = store.issue_hop_state(h.issue_id).0.max(1);
                            ReviewPrep::DeliverOutbound(Box::new((h, peer, send_command_id, hops)))
                        } else {
                            ReviewPrep::CommitLocal
                        }
                    }
                };
                match prep {
                    ReviewPrep::Cached(cached) => Ok((*cached, Vec::new())),
                    ReviewPrep::CommitLocal => {
                        let mut store = self.store.write().await;
                        if let Some(cached) = store
                            .check_command(ctx.principal_uuid, command_id, &full_digest)
                            .map_err(|c| map_err(c, "command id check failed"))?
                        {
                            return Ok((cached, Vec::new()));
                        }
                        let handoff = store
                            .review_peer_handoff_with_command(
                                handoff_id,
                                &challenge_id,
                                accept,
                                None,
                                (ctx.principal_uuid, command_id, full_digest),
                            )
                            .map_err(|c| map_err(c, "review handoff failed"))?;
                        for evt in store.drain_broadcasts() {
                            let _ = self.events_tx.send(evt);
                        }
                        Ok((SomadResponse::PeerHandoff { handoff }, Vec::new()))
                    }
                    ReviewPrep::DeliverOutbound(boxed) => {
                        let (handoff, peer, send_command_id, hops) = *boxed;
                        // Serialize concurrent reviews for the same handoff BEFORE any outbound I/O.
                        {
                            let mut inflight = self.in_flight_handoffs.lock().await;
                            if !inflight.insert(handoff_id) {
                                return Err(map_err(
                                    ErrorCode::RevisionConflict,
                                    "handoff delivery already in flight",
                                ));
                            }
                        }
                        let send_cmd = synapse::ids::CommandId::from_client(send_command_id)
                            .map_err(|_| map_err(ErrorCode::Internal, "invalid send command id"))?;
                        let delivery_res = self
                            .send_outbound_peer_handoff(
                                &peer,
                                &handoff,
                                send_cmd,
                                hops,
                                ctx.principal_uuid,
                            )
                            .await;
                        {
                            let mut inflight = self.in_flight_handoffs.lock().await;
                            inflight.remove(&handoff_id);
                        }
                        let remote_resp = delivery_res.map_err(|c| {
                            map_err(
                                c,
                                "remote peer delivery failed; handoff remains pending_review for retry",
                            )
                        })?;
                        if !remote_resp.ok {
                            return Err(map_err(
                                remote_resp.code.unwrap_or(ErrorCode::Forbidden),
                                "remote peer rejected cross-server handoff",
                            ));
                        }
                        let mut store = self.store.write().await;
                        if let Some(cached) = store
                            .check_command(ctx.principal_uuid, command_id, &full_digest)
                            .map_err(|c| map_err(c, "command id check failed"))?
                        {
                            return Ok((cached, Vec::new()));
                        }
                        let handoff = store
                            .review_peer_handoff_with_command(
                                handoff_id,
                                &challenge_id,
                                true,
                                remote_resp.receipt_hash,
                                (ctx.principal_uuid, command_id, full_digest),
                            )
                            .map_err(|c| map_err(c, "review handoff failed"))?;
                        for evt in store.drain_broadcasts() {
                            let _ = self.events_tx.send(evt);
                        }
                        Ok((SomadResponse::PeerHandoff { handoff }, Vec::new()))
                    }
                }
            }
            SomadRequest::ApplyInboxMutation {
                command_id,
                mutation,
            } => {
                let mut store = self.store.write().await;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let item = store
                    .apply_inbox_mutation(ctx.principal_uuid, mutation)
                    .map_err(|c| map_err(c, "inbox mutation failed"))?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                let resp = SomadResponse::InboxItem { item };
                store
                    .record_command(ctx.principal_uuid, command_id, full_digest, resp.clone())
                    .map_err(|_| map_err(ErrorCode::Internal, "command record persist failed"))?;
                Ok((resp, Vec::new()))
            }
            SomadRequest::GetApproval { approval_id } => {
                let store = self.store.read().await;
                let approval = store
                    .state()
                    .approvals
                    .get(&approval_id)
                    .cloned()
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "approval not found"))?;
                Ok((SomadResponse::Approval { approval }, Vec::new()))
            }
            SomadRequest::DecideApproval {
                command_id,
                approval_id,
                base_revision,
                decision,
            } => {
                let mut store = self.store.write().await;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let meta = store
                    .state()
                    .approval_meta
                    .get(&approval_id)
                    .cloned()
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "approval metadata missing"))?;
                let approver = AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid);
                decide_approval(
                    &policy,
                    ctx.trust,
                    &ctx.role,
                    &approver,
                    &meta.target_bot_slug,
                    &meta.required_approver_circles,
                    &meta.payload_sha256,
                    &meta.payload_sha256,
                    meta.policy_generation,
                )
                .map_err(|c| map_err(c, "approval decision denied"))?;
                let (approval, release_run) = store
                    .decide_approval_with_command_and_run(
                        approval_id,
                        base_revision,
                        decision,
                        HostId::from_uuid(policy.host_id),
                        meta.held_run,
                        (ctx.principal_uuid, command_id, full_digest),
                    )
                    .map_err(|c| map_err(c, "apply approval decision failed"))?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                let resp = SomadResponse::Approval { approval };
                drop(store);
                if let Some((run, held)) = release_run {
                    let _ = self
                        .execute_and_finish_run_with_command(
                            run.run_id,
                            held.issue_id,
                            held.bot_id,
                            Some((held.principal, held.command_id, held.request_digest)),
                        )
                        .await;
                }
                Ok((resp, Vec::new()))
            }
            SomadRequest::SendChatMessage {
                command_id,
                thread_id,
                text,
            } => {
                let actor = Self::caller_auth_principal(&policy, ctx);
                let mut store = self.store.write().await;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                if !Self::is_thread_authorized(&policy, ctx, &actor, &store, thread_id) {
                    return Err(map_err(ErrorCode::NotFound, "thread not found"));
                }
                let origin = EventStore::local_human_origin(
                    &policy.daemon_name,
                    &ctx.principal_id,
                    ctx.principal_uuid,
                );
                let (turn, seq) = store
                    .commit_turn_with_command(
                        thread_id,
                        origin,
                        text.clone(),
                        false,
                        Some((ctx.principal_uuid, command_id, full_digest)),
                    )
                    .map_err(|c| map_err(c, "chat commit failed"))?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                let resp = SomadResponse::ChatAccepted {
                    turn_id: turn.turn_id,
                    sequence: seq,
                };
                let delta_chunks = vec![text];
                Ok((
                    resp,
                    vec![(thread_id, turn.turn_id, turn.item_id, delta_chunks)],
                ))
            }
            SomadRequest::ListSessions { limit, .. } => {
                let store = self.store.read().await;
                let include_tainted = can_read_peer_tainted_thread(true, &ctx.role, false);
                let sessions = store
                    .state()
                    .sessions
                    .values()
                    .filter(|s| matches!(s.kind, SessionKind::Standing { .. }))
                    .filter(|s| !s.peer_tainted || include_tainted)
                    .take((limit as usize).clamp(1, 500))
                    .cloned()
                    .collect();
                Ok((SomadResponse::Sessions { sessions }, Vec::new()))
            }
            SomadRequest::GetThreadHistory {
                thread_id,
                before,
                limit,
            } => {
                let actor = Self::caller_auth_principal(&policy, ctx);
                let store = self.store.read().await;
                if !Self::is_thread_authorized(&policy, ctx, &actor, &store, thread_id) {
                    return Err(map_err(ErrorCode::NotFound, "thread not found"));
                }
                let session = store
                    .state()
                    .sessions
                    .get(&thread_id)
                    .cloned()
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "thread not found"))?;
                let max_seq = before.map_or(u64::MAX, |s| s.0);
                let turns = store
                    .state()
                    .turns
                    .get(&thread_id)
                    .map(|v| {
                        v.iter()
                            .filter(|t| t.sequence.0 < max_seq)
                            .take((limit as usize).clamp(1, 500))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                Ok((SomadResponse::ThreadHistory { session, turns }, Vec::new()))
            }
            SomadRequest::ListSquads { workspace_id } => {
                let store = self.store.read().await;
                let squads = store
                    .state()
                    .squads
                    .values()
                    .filter(|s| s.workspace_id == workspace_id)
                    .cloned()
                    .collect();
                Ok((SomadResponse::Squads { squads }, Vec::new()))
            }
            SomadRequest::ListAutopilots { workspace_id } => {
                let store = self.store.read().await;
                let autopilots = store
                    .state()
                    .autopilots
                    .values()
                    .filter(|a| a.workspace_id == workspace_id)
                    .cloned()
                    .collect();
                Ok((SomadResponse::Autopilots { autopilots }, Vec::new()))
            }
            SomadRequest::CreatePairingCode { label, .. } => {
                if !can_perform_operator_action(
                    ctx.trust,
                    &ctx.role,
                    PrivilegedOperatorAction::PeerReviewOrRevoke,
                ) {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "CreatePairingCode requires LocalUnixOwner",
                    ));
                }
                let (code, expires_str) = self.pairing.create_code(label).await;
                let expires_at = synapse::ids::Timestamp::parse(&expires_str)
                    .map_err(|_| map_err(ErrorCode::Internal, "timestamp error"))?;
                Ok((SomadResponse::PairingCode { code, expires_at }, Vec::new()))
            }
            SomadRequest::QueryActivity {
                after,
                limit,
                include_full,
            } => {
                if include_full
                    && !can_perform_operator_action(
                        ctx.trust,
                        &ctx.role,
                        PrivilegedOperatorAction::ActivityFullOrPrune,
                    )
                {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "QueryActivity include_full requires LocalUnixOwner",
                    ));
                }
                let store = self.store.read().await;
                let entries = store.query_activity(after, limit);
                Ok((SomadResponse::Activity { entries }, Vec::new()))
            }
            SomadRequest::PruneActivity {
                through_sequence, ..
            } => {
                if !can_perform_operator_action(
                    ctx.trust,
                    &ctx.role,
                    PrivilegedOperatorAction::ActivityFullOrPrune,
                ) {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "PruneActivity requires LocalUnixOwner",
                    ));
                }
                let mut store = self.store.write().await;
                store
                    .prune_activity(through_sequence)
                    .map_err(|_| map_err(ErrorCode::Internal, "prune failed"))?;
                Ok((
                    SomadResponse::ActivityPruned { through_sequence },
                    Vec::new(),
                ))
            }
            SomadRequest::EngramDocGateway(gw_req) => {
                let req_workspace_id = match &gw_req {
                    synapse::somad::EngramDocGatewayRequest::ListMounts => None,
                    synapse::somad::EngramDocGatewayRequest::GetDoc { workspace_id, .. }
                    | synapse::somad::EngramDocGatewayRequest::ListDocs { workspace_id, .. }
                    | synapse::somad::EngramDocGatewayRequest::SearchDocs {
                        workspace_id, ..
                    } => *workspace_id,
                };
                let caller = AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid);
                let viewers = [caller].into_iter().collect();
                let auth_ctx = AuthContext {
                    actor: caller,
                    delegators: vec![caller],
                    channel_viewers: viewers,
                    workspace_id: req_workspace_id,
                    peer_ceiling: None,
                    hops: 0,
                    worker_depth: 0,
                    workers_spawned: 0,
                    active_handoff_ancestors: Vec::new(),
                    policy_generation: policy.policy_generation,
                };
                let mut all_vaults: Vec<String> = policy
                    .vault_grants
                    .iter()
                    .flat_map(|(_, vs, _)| vs.iter().cloned())
                    .collect();
                all_vaults.sort();
                all_vaults.dedup();
                let target_slug = policy.bots_by_slug.keys().next().map_or("", String::as_str);
                let eff =
                    evaluate_effective_scope(&policy, &auth_ctx, target_slug, &all_vaults, None);
                let assertion = self.signing_key.mint_assertion(
                    HostId::from_uuid(policy.host_id),
                    Uuid::now_v7(),
                    &auth_ctx,
                    eff.vault_perms,
                    Classification::Internal,
                    30,
                    None,
                );
                let resp = self
                    .engram
                    .gateway(gw_req, assertion)
                    .await
                    .map_err(|c| map_err(c, "engram gateway unavailable or refused"))?;
                Ok((resp, Vec::new()))
            }
        }
    }

    /// Executes a queued run through the `RunExecutor` seam, appends dense log lines,
    /// finishes the run, and broadcasts all resulting durable events in sequence order.
    pub async fn execute_and_finish_run(
        &self,
        run_id: synapse::ids::RunId,
        issue_id: synapse::ids::IssueId,
        bot_id: BotId,
    ) -> Result<synapse::somad::TaskRunRecord, ErrorCode> {
        self.execute_and_finish_run_with_command(run_id, issue_id, bot_id, None)
            .await
    }

    /// Same as [`Self::execute_and_finish_run`], optionally updating `CommandRecorded` atomically.
    pub async fn execute_and_finish_run_with_command(
        &self,
        run_id: synapse::ids::RunId,
        issue_id: synapse::ids::IssueId,
        bot_id: BotId,
        command: Option<(Uuid, synapse::ids::CommandId, String)>,
    ) -> Result<synapse::somad::TaskRunRecord, ErrorCode> {
        let output = self
            .executor
            .execute_run(run_id, issue_id, bot_id, format!("issue:{issue_id}"))
            .await;
        let mut store = self.store.write().await;
        for (stream, text) in output.log_lines {
            let _ = store.append_run_log(run_id, &stream, text);
        }
        let final_state = if output.succeeded {
            synapse::somad::RunState::Succeeded
        } else {
            synapse::somad::RunState::Failed
        };
        let run = store.finish_run_with_command(run_id, final_state, command)?;
        for evt in store.drain_broadcasts() {
            let _ = self.events_tx.send(evt);
        }
        Ok(run)
    }

    /// Reconciles any `Queued` or `Running` runs stranded by a crash after reservation.
    pub async fn reconcile_unfinished_runs(&self) {
        let pending: Vec<(synapse::ids::RunId, synapse::ids::IssueId, BotId)> = {
            let store = self.store.read().await;
            store
                .state()
                .runs
                .values()
                .filter(|r| {
                    matches!(
                        r.state,
                        synapse::somad::RunState::Queued | synapse::somad::RunState::Running
                    )
                })
                .map(|r| (r.run_id, r.issue_id, r.bot_id))
                .collect()
        };
        for (run_id, issue_id, bot_id) in pending {
            let _ = self.execute_and_finish_run(run_id, issue_id, bot_id).await;
        }
    }

    /// Sends an accepted cross-server handoff over mTLS 1.3 `PeerTls` (`ALPN synapse-peer/1`)
    /// with RFC 9266 `EXPORTER-Channel-Binding` Ed25519 transcript proof.
    pub async fn send_outbound_peer_handoff(
        &self,
        peer: &crate::authz::CompiledPeer,
        handoff: &synapse::somad::PeerHandoffRecord,
        command_id: synapse::ids::CommandId,
        hops: u8,
        sender_id: Uuid,
    ) -> Result<crate::transport::peer_tls::PeerHandoffResponse, ErrorCode> {
        const PEER_DELIVERY_DEADLINE: Duration = Duration::from_secs(2);
        let client_cfg = crate::transport::peer_tls::build_peer_client_config(
            &self.tls_identity,
            peer.tls_spki_sha256.clone(),
        )
        .map_err(|_| ErrorCode::Unavailable)?;
        let raw = tokio::time::timeout(
            PEER_DELIVERY_DEADLINE,
            tokio::net::TcpStream::connect(&peer.endpoint),
        )
        .await
        .map_err(|_| ErrorCode::Unavailable)?
        .map_err(|_| ErrorCode::Unavailable)?;
        let domain = rustls_pki_types::ServerName::try_from(peer.daemon_name.clone())
            .map_err(|_| ErrorCode::Malformed)?;
        let connector = tokio_rustls::TlsConnector::from(client_cfg);
        let mut tls_stream =
            tokio::time::timeout(PEER_DELIVERY_DEADLINE, connector.connect(domain, raw))
                .await
                .map_err(|_| ErrorCode::Unavailable)?
                .map_err(|_| ErrorCode::Unavailable)?;
        let (_, conn) = tls_stream.get_ref();
        let cb = crate::transport::peer_tls::export_channel_binding(conn)
            .map_err(|_| ErrorCode::Unauthenticated)?;
        let auth = crate::transport::peer_tls::build_peer_auth_proof(
            self.config.host.id,
            &self.config.host.name,
            peer.enrollment_id,
            &self.signing_key,
            &cb,
            peer.spt_secret.as_deref().unwrap_or(""),
        );
        let req = crate::transport::peer_tls::PeerHandoffRequest {
            auth,
            sender_command_id: command_id,
            sender_kind: crate::config::PrincipalKind::Human,
            sender_id,
            target_bot_slug: handoff.to.name().to_owned(),
            issue_id: handoff.issue_id,
            hops,
        };
        write_async_frame(&mut tls_stream, &req, MAX_FRAME_BYTES)
            .await
            .map_err(|_| ErrorCode::Unavailable)?;
        let mut dec = pre_auth_decoder();
        let mut buf = [0u8; 4096];
        loop {
            if let Ok(Some(resp)) =
                dec.try_next::<crate::transport::peer_tls::PeerHandoffResponse>()
            {
                return Ok(resp);
            }
            let n = tokio::time::timeout(PEER_DELIVERY_DEADLINE, tls_stream.read(&mut buf))
                .await
                .map_err(|_| ErrorCode::Unavailable)?
                .map_err(|_| ErrorCode::Unavailable)?;
            if n == 0 {
                return Err(ErrorCode::Unavailable);
            }
            dec.push(&buf[..n]).map_err(|_| ErrorCode::Malformed)?;
        }
    }

    /// Handles an authenticated inbound `PeerTls` handoff request (`INV-AUTH-09`, `INV-AUTH-10`).
    pub async fn handle_inbound_peer_handoff(
        &self,
        req: &crate::transport::peer_tls::PeerHandoffRequest,
        channel_binding: &[u8; 32],
        dedup_id: Uuid,
    ) -> crate::transport::peer_tls::PeerHandoffResponse {
        use crate::transport::peer_tls::{PeerHandoffResponse, verify_peer_auth_proof};
        let reject = |code: ErrorCode| PeerHandoffResponse {
            ok: false,
            code: Some(code),
            dedup_id,
            receipt_hash: None,
        };
        let Some(rec) = self.peers.get_by_enrollment(req.auth.enrollment_id).await else {
            return reject(ErrorCode::Unauthenticated);
        };
        if let Err(code) = verify_peer_auth_proof(&rec, &req.auth, channel_binding) {
            return reject(code);
        }
        let policy = self.policy.read().await.clone();
        let caller = AuthPrincipal {
            issuer: rec.host_id,
            kind: req.sender_kind,
            id: req.sender_id,
        };
        let ceiling = match crate::authz::evaluate_bilateral_peer_grant(
            &policy,
            rec.host_id,
            &caller,
            &req.target_bot_slug,
            crate::config::PeerAction::HandOff,
            req.hops,
            crate::fs_util::now_unix_secs(),
        ) {
            Ok(c) => c,
            Err(code) => return reject(code),
        };
        let mut store = self.store.write().await;
        if let Some(existing) = store.state().peer_receipts.get(&dedup_id) {
            return PeerHandoffResponse {
                ok: true,
                code: None,
                dedup_id,
                receipt_hash: Some(existing.receipt_hash.clone()),
            };
        }
        let receipt_hash = sha256_hex(
            format!(
                "{dedup_id}|{}|{}|{}|{}",
                ceiling.enrollment_id,
                ceiling.grant_revision,
                policy.policy_generation,
                req.issue_id
            )
            .as_bytes(),
        );
        let from_addr =
            QualifiedAddress::parse(&format!("{}@{}", req.sender_id.simple(), rec.daemon_name))
                .or_else(|_| QualifiedAddress::parse(&format!("peer@{}", rec.daemon_name)));
        let to_addr =
            QualifiedAddress::parse(&format!("{}@{}", req.target_bot_slug, policy.daemon_name));
        let mut batch = vec![crate::store::StoredEvent::PeerReceiptRecorded {
            dedup_id,
            enrollment_id: ceiling.enrollment_id,
            grant_revision: ceiling.grant_revision,
            receipt_hash: receipt_hash.clone(),
        }];
        if let (Ok(from), Ok(to)) = (from_addr, to_addr) {
            let origin = EventStore::local_bot_origin(&rec.daemon_name, from.name(), req.sender_id);
            let handoff = synapse::somad::PeerHandoffRecord {
                handoff_id: ItemId::from_uuid(dedup_id),
                direction: synapse::somad::HandoffDirection::CrossServer,
                from,
                to,
                issue_id: req.issue_id,
                origin,
                status: synapse::somad::HandoffStatus::Accepted,
                review_challenge_id: None,
                receipt_hash: Some(receipt_hash.clone()),
                updated_at: crate::fs_util::now_timestamp(),
            };
            batch.push(crate::store::StoredEvent::PeerHandoffUpdated(handoff));
        }
        if store
            .append(crate::store::StoredEvent::Batch(batch))
            .is_err()
        {
            return reject(ErrorCode::Internal);
        }
        PeerHandoffResponse {
            ok: true,
            code: None,
            dedup_id,
            receipt_hash: Some(receipt_hash),
        }
    }

    fn caller_auth_principal(policy: &CompiledPolicy, ctx: &ConnectionContext) -> AuthPrincipal {
        if ctx.scoped_bot.is_some() {
            AuthPrincipal::local_bot(policy.host_id, ctx.principal_uuid)
        } else {
            AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid)
        }
    }

    fn compute_project_chat_binding(
        policy: &CompiledPolicy,
        ctx: &ConnectionContext,
        actor: &AuthPrincipal,
        store: &EventStore,
        project: &ProjectRecord,
    ) -> Option<ProjectChatBinding> {
        let lead = policy.authorize_project_chat(
            &ctx.role,
            actor,
            &ctx.delegators,
            project.project_id,
            project.workspace_id,
            &store.state().squads,
        )?;
        let lead_bot_id = BotId::from_uuid(lead.id);
        let (session_id, thread_id) =
            policy.project_chat_ids(project.project_id, ctx.principal_uuid, lead_bot_id);
        let lead_bot_slug = AgentSlug::parse(&lead.slug).ok()?;
        let peer_tainted = store
            .state()
            .sessions
            .get(&thread_id)
            .is_some_and(|s| s.peer_tainted);
        Some(ProjectChatBinding {
            project_id: project.project_id,
            workspace_id: project.workspace_id,
            session_id,
            thread_id,
            lead_bot_id,
            lead_bot_slug,
            lead_display_name: lead.display_name.clone(),
            peer_tainted,
            policy_generation: policy.policy_generation,
        })
    }

    fn decorate_project_for_caller(
        policy: &CompiledPolicy,
        ctx: &ConnectionContext,
        actor: &AuthPrincipal,
        store: &EventStore,
        project: &ProjectRecord,
    ) -> ProjectRecord {
        let mut decorated = project.clone();
        let binding = Self::compute_project_chat_binding(policy, ctx, actor, store, project);
        decorated.lead_thread_id = binding.as_ref().map(|b| b.thread_id);
        decorated.private_chat = binding;
        decorated
    }

    fn is_thread_authorized(
        policy: &CompiledPolicy,
        ctx: &ConnectionContext,
        actor: &AuthPrincipal,
        store: &EventStore,
        thread_id: ThreadId,
    ) -> bool {
        let include_tainted = can_read_peer_tainted_thread(true, &ctx.role, false);
        let Some(session) = store.state().sessions.get(&thread_id) else {
            return false;
        };
        if session.peer_tainted && !include_tainted {
            return false;
        }
        match &session.kind {
            SessionKind::Standing { .. } => true,
            SessionKind::ProjectChat {
                workspace_id,
                project_id,
                lead_bot_id,
            } => {
                if store.session_owner(thread_id) != Some(ctx.principal_uuid) {
                    return false;
                }
                let Some(lead) = policy.authorize_project_chat(
                    &ctx.role,
                    actor,
                    &ctx.delegators,
                    *project_id,
                    *workspace_id,
                    &store.state().squads,
                ) else {
                    return false;
                };
                BotId::from_uuid(lead.id) == *lead_bot_id
            }
        }
    }

    fn is_target_authorized(
        policy: &CompiledPolicy,
        ctx: &ConnectionContext,
        actor: &AuthPrincipal,
        store: &EventStore,
        target: &SomadSubscriptionTarget,
    ) -> bool {
        match target {
            SomadSubscriptionTarget::Thread { thread_id } => {
                Self::is_thread_authorized(policy, ctx, actor, store, *thread_id)
            }
            SomadSubscriptionTarget::Workspace { workspace_id } => {
                policy.can_view_workspace(*workspace_id, actor, &ctx.delegators)
            }
            SomadSubscriptionTarget::Project { project_id } => {
                store.state().projects.get(project_id).is_some_and(|p| {
                    policy.can_view_project(p.workspace_id, *project_id, actor, &ctx.delegators)
                })
            }
            SomadSubscriptionTarget::Issue { issue_id } => {
                store.state().issues.get(issue_id).is_some_and(|i| {
                    store.state().projects.get(&i.project_id).is_some_and(|p| {
                        policy.can_view_project(
                            p.workspace_id,
                            p.project_id,
                            actor,
                            &ctx.delegators,
                        )
                    })
                })
            }
            _ => true,
        }
    }

    /// Recompiles and publishes a new `SomadConfig` policy generation live with `fsync`,
    /// serialized under `policy_reload_lock` so concurrent reloads and peer revocations
    /// never regress `policy_generation` or restore stale config.
    pub async fn reload_policy(&self, new_config: SomadConfig) -> Result<u64, String> {
        let _reload_guard = self.policy_reload_lock.lock().await;
        let new_gen = {
            let mut guard = self.epoch_store.lock().await;
            guard
                .bump()
                .map_err(|e| format!("failed to bump policy generation: {e}"))?
        };
        let new_policy = Arc::new(
            CompiledPolicy::compile(&new_config, self.owner.as_ref(), new_gen)
                .map_err(|e| format!("failed to compile reloaded policy: {e}"))?,
        );
        *self.live_config.write().await = new_config;
        *self.policy.write().await = new_policy;
        let _ = self
            .resync_tx
            .send((Uuid::nil(), ResyncReason::VisibilityRevoked));
        Ok(new_gen)
    }

    /// Revokes a peer enrollment live inside the running node (`INV-AUTH-10`, §5.3):
    /// 1. `fsync` registry removal + bumped `policy_generation` + `pending_invalidation = true`,
    ///    and publish the bumped generation to the live `self.policy`.
    /// 2. Close active `PeerTls` connections bound to `enrollment_id`.
    /// 3. Emit `ResyncFrame { reason: VisibilityRevoked }` on subscribed client streams.
    /// 4. Durably cancel pending cross-server handoffs targeting that peer (fail closed on error).
    /// 5. Push `InvalidatePolicyGeneration` to the configured Engram connector using local `host.id`.
    /// 6. Clear `pending_invalidation` with `fsync`.
    pub async fn revoke_peer(
        &self,
        alias: &str,
    ) -> Result<crate::transport::peer_tls::RevokeOutcome, String> {
        use crate::transport::peer_tls::RevokeOutcome;
        let Some(peer) = self
            .peers
            .reload_and_get(alias)
            .await
            .map_err(|_| "revocation failed reading peer registry".to_owned())?
        else {
            return Err(format!("peer '{alias}' not found"));
        };
        let eid = peer.enrollment_id;
        let daemon_name = peer.daemon_name.clone();

        // Step 1: serialize with reload_policy so revocation recompiles the latest live config
        // and never regresses policy_generation.
        let _reload_guard = self.policy_reload_lock.lock().await;
        let new_gen = {
            let mut guard = self.epoch_store.lock().await;
            if let Ok(g) = guard.begin_revocation_with_daemon(eid, &daemon_name) {
                g
            } else {
                self.peers.mark_offline_fail_closed();
                return Ok(RevokeOutcome::OfflineFailClosed);
            }
        };
        if self.peers.remove_enrollment_and_persist(eid).await.is_err() {
            self.peers.mark_offline_fail_closed();
            return Ok(RevokeOutcome::OfflineFailClosed);
        }
        // Publish the committed generation using the live config (not stale startup self.config).
        let current_cfg = self.live_config.read().await.clone();
        let new_policy = Arc::new(
            CompiledPolicy::compile(&current_cfg, self.owner.as_ref(), new_gen)
                .map_err(|e| format!("failed to recompile policy at generation {new_gen}: {e}"))?,
        );
        *self.policy.write().await = new_policy;

        // Step 2: immediately signal and close active PeerTls connections bound to enrollment_id.
        let active_cancels = {
            let mut conns = self.active_peer_conns.lock().await;
            conns.remove(&eid).unwrap_or_default()
        };
        for (_, cancel_tx) in active_cancels {
            let _ = cancel_tx.send(());
        }

        // Step 3: emit ResyncFrame { reason: VisibilityRevoked }.
        let _ = self.resync_tx.send((eid, ResyncReason::VisibilityRevoked));

        // Step 4: durably cancel pending peer handoffs; fail closed if WAL append fails.
        {
            let mut store = self.store.write().await;
            if store
                .cancel_pending_handoffs_for_peer(&daemon_name)
                .is_err()
            {
                self.peers.mark_offline_fail_closed();
                return Ok(RevokeOutcome::OfflineFailClosed);
            }
            for evt in store.drain_broadcasts() {
                let _ = self.events_tx.send(evt);
            }
        }
        // Clear this enrollment's pending cancellation daemon entry immediately so a delayed
        // Engram ack or later restart cannot cancel handoffs created for a replacement enrollment.
        if self
            .epoch_store
            .lock()
            .await
            .clear_pending_daemon(eid)
            .is_err()
        {
            self.peers.mark_offline_fail_closed();
            return Ok(RevokeOutcome::OfflineFailClosed);
        }

        // Step 5: push InvalidatePolicyGeneration to configured Engram connector (local host issuer).
        let local_host_id = HostId::from_uuid(self.config.host.id);
        let engram_acked = self
            .engram
            .invalidate_policy_generation(local_host_id, new_gen)
            .await;
        if !engram_acked {
            return Ok(RevokeOutcome::PendingEngramAck {
                new_generation: new_gen,
            });
        }

        // Step 6: clear pending_invalidation with fsync.
        if self
            .epoch_store
            .lock()
            .await
            .complete_revocation(eid)
            .is_err()
        {
            self.peers.mark_offline_fail_closed();
            return Ok(RevokeOutcome::OfflineFailClosed);
        }
        Ok(RevokeOutcome::Completed {
            new_generation: new_gen,
        })
    }

    /// Replays any durable `pending_invalidation` markers at startup (`INV-AUTH-10`):
    /// 1. Durably removes any matching `pending_revoked_enrollments` from `peers.json` (preserving
    ///    any newer enrollment for the same alias).
    /// 2. Durably cancels pending handoffs for any `pending_revoked_daemons` (fail closed if WAL fails).
    /// 3. Pushes `InvalidatePolicyGeneration` to `engramd` and clears the marker only after all succeed.
    pub async fn replay_pending_invalidations(&self) {
        let (pending, generation, host_id, pending_ids, pending_by_enr) = {
            let epoch = self.epoch_store.lock().await;
            (
                epoch.pending_invalidation(),
                epoch.generation(),
                HostId::from_uuid(self.config.host.id),
                epoch.pending_revoked_ids(),
                epoch.pending_revoked_by_enrollment(),
            )
        };
        if !pending {
            return;
        }
        for eid in &pending_ids {
            if self
                .peers
                .remove_enrollment_and_persist(*eid)
                .await
                .is_err()
            {
                self.peers.mark_offline_fail_closed();
                return;
            }
        }
        if !pending_by_enr.is_empty() {
            for (eid, daemon_name) in &pending_by_enr {
                {
                    let mut store = self.store.write().await;
                    if store.cancel_pending_handoffs_for_peer(daemon_name).is_err() {
                        self.peers.mark_offline_fail_closed();
                        return;
                    }
                    for evt in store.drain_broadcasts() {
                        let _ = self.events_tx.send(evt);
                    }
                }
                if self
                    .epoch_store
                    .lock()
                    .await
                    .clear_pending_daemon(*eid)
                    .is_err()
                {
                    self.peers.mark_offline_fail_closed();
                    return;
                }
            }
        }
        if self
            .engram
            .invalidate_policy_generation(host_id, generation)
            .await
        {
            let mut epoch = self.epoch_store.lock().await;
            let enrolled_ids: Vec<Uuid> = epoch.pending_revoked_ids();
            for eid in enrolled_ids {
                let _ = epoch.complete_revocation(eid);
            }
        }
    }

    /// Runs the Unix socket listener, optional TCP `PairedTls` listeners, and optional
    /// mTLS `PeerTls` federation listeners until Ctrl-C / SIGTERM.
    #[allow(clippy::too_many_lines)]
    pub async fn serve(
        self: Arc<Self>,
        unix_path: PathBuf,
        tcp_addrs: Vec<std::net::SocketAddr>,
        peer_addrs: Vec<std::net::SocketAddr>,
    ) -> std::io::Result<()> {
        self.replay_pending_invalidations().await;
        self.reconcile_unfinished_runs().await;
        let unix_listener = LocalUnixListener::bind(&unix_path)?;
        let node_unix = Arc::clone(&self);
        let unix_task = tokio::spawn(async move {
            loop {
                match unix_listener.accept_verified().await {
                    Ok((stream, _uid)) => {
                        let node = Arc::clone(&node_unix);
                        tokio::spawn(async move {
                            Box::pin(node.serve_unix_stream(stream)).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        });

        let admin_sock_path = self.state_dir.join("run/somad-admin.sock");
        let admin_listener = LocalUnixListener::bind(&admin_sock_path)?;
        let node_admin = Arc::clone(&self);
        let admin_task = tokio::spawn(async move {
            loop {
                match admin_listener.accept_verified().await {
                    Ok((mut stream, _uid)) => {
                        let node = Arc::clone(&node_admin);
                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 4096];
                            let n =
                                tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
                                    .await;
                            let Ok(Ok(n)) = n else { return };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            let Ok(req) = serde_json::from_slice::<serde_json::Value>(&buf) else {
                                return;
                            };
                            let resp = if req.get("action").and_then(|v| v.as_str())
                                == Some("revoke_peer")
                            {
                                let alias = req
                                    .get("alias")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default();
                                match node.revoke_peer(alias).await {
                                    Ok(crate::transport::peer_tls::RevokeOutcome::Completed {
                                        new_generation,
                                    }) => serde_json::json!({
                                        "ok": true,
                                        "outcome": "completed",
                                        "new_generation": new_generation,
                                    }),
                                    Ok(
                                        crate::transport::peer_tls::RevokeOutcome::PendingEngramAck {
                                            new_generation,
                                        },
                                    ) => serde_json::json!({
                                        "ok": false,
                                        "outcome": "pending_engram_ack",
                                        "new_generation": new_generation,
                                    }),
                                    Ok(
                                        crate::transport::peer_tls::RevokeOutcome::OfflineFailClosed,
                                    ) => serde_json::json!({
                                        "ok": false,
                                        "outcome": "offline_fail_closed",
                                    }),
                                    Err(err) => serde_json::json!({
                                        "ok": false,
                                        "outcome": "error",
                                        "error": err,
                                    }),
                                }
                            } else {
                                serde_json::json!({
                                    "ok": false,
                                    "outcome": "error",
                                    "error": "unknown admin action",
                                })
                            };
                            if let Ok(mut out) = serde_json::to_vec(&resp) {
                                out.push(b'\n');
                                let _ = stream.write_all(&out).await;
                            }
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        });

        let mut tcp_tasks = Vec::new();
        for addr in tcp_addrs {
            let listener = TcpListener::bind(addr).await?;
            let acceptor = self.tls_identity.acceptor()?;
            let node_tcp = Arc::clone(&self);
            tcp_tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((raw_stream, peer_addr)) = listener.accept().await else {
                        continue;
                    };
                    let Some(_permit) = node_tcp.pairing.try_acquire_pre_auth() else {
                        drop(raw_stream);
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let node = Arc::clone(&node_tcp);
                    tokio::spawn(async move {
                        if let Ok(tls_stream) = acceptor.accept(raw_stream).await {
                            Box::pin(node.serve_paired_tls_stream(tls_stream, peer_addr.ip()))
                                .await;
                        }
                    });
                }
            }));
        }

        let peer_sem = Arc::new(tokio::sync::Semaphore::new(
            crate::transport::peer_tls::MAX_PEER_HANDLERS,
        ));
        let next_conn_id = Arc::new(std::sync::atomic::AtomicU64::new(1));
        for addr in peer_addrs {
            let listener = TcpListener::bind(addr).await?;
            let pinned_spkis = self.peers.pinned_spkis().await;
            let server_cfg = crate::transport::peer_tls::build_peer_server_config(
                &self.tls_identity,
                pinned_spkis,
            )?;
            let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
            let node_peer = Arc::clone(&self);
            let sem = Arc::clone(&peer_sem);
            let conn_ids = Arc::clone(&next_conn_id);
            tcp_tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((raw_stream, _peer_addr)) = listener.accept().await else {
                        continue;
                    };
                    if node_peer.peers.is_offline_fail_closed() {
                        drop(raw_stream);
                        continue;
                    }
                    let Ok(_permit) = sem.clone().try_acquire_owned() else {
                        drop(raw_stream);
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let node = Arc::clone(&node_peer);
                    let conn_id = conn_ids.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let handle = tokio::spawn(async move {
                        if let Ok(Ok(mut tls_stream)) =
                            tokio::time::timeout(HANDSHAKE_DEADLINE, acceptor.accept(raw_stream))
                                .await
                        {
                            let (_, conn) = tls_stream.get_ref();
                            if conn.alpn_protocol() != Some(crate::transport::peer_tls::PEER_ALPN) {
                                return;
                            }
                            let Ok(cb) = crate::transport::peer_tls::export_channel_binding(conn)
                            else {
                                return;
                            };
                            let mut dec = pre_auth_decoder();
                            let mut buf = [0u8; 4096];
                            let req_opt = loop {
                                if let Ok(Some(req)) =
                                    dec.try_next::<crate::transport::peer_tls::PeerHandoffRequest>()
                                {
                                    break Some(req);
                                }
                                let Ok(Ok(n)) = tokio::time::timeout(
                                    HANDSHAKE_DEADLINE,
                                    tls_stream.read(&mut buf),
                                )
                                .await
                                else {
                                    break None;
                                };
                                if n == 0 || dec.push(&buf[..n]).is_err() {
                                    break None;
                                }
                            };
                            let Some(req) = req_opt else {
                                return;
                            };
                            let eid = req.auth.enrollment_id;
                            let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel();
                            node.active_peer_conns
                                .lock()
                                .await
                                .entry(eid)
                                .or_default()
                                .push((conn_id, cancel_tx));
                            let dedup_id = crate::transport::peer_tls::peer_dedup_command_id(
                                HostId::from_uuid(req.auth.host_id),
                                req.sender_command_id,
                            );
                            tokio::select! {
                                _ = &mut cancel_rx => {}
                                () = async {
                                    let resp = node.handle_inbound_peer_handoff(&req, &cb, dedup_id).await;
                                    let _ =
                                        write_async_frame(&mut tls_stream, &resp, MAX_FRAME_BYTES).await;
                                } => {}
                            }
                            let mut conns = node.active_peer_conns.lock().await;
                            if let Some(entries) = conns.get_mut(&eid) {
                                entries.retain(|(id, _)| *id != conn_id);
                                if entries.is_empty() {
                                    conns.remove(&eid);
                                }
                            }
                        }
                    });
                    drop(handle);
                }
            }));
        }

        let _ = tokio::signal::ctrl_c().await;
        unix_task.abort();
        admin_task.abort();
        for t in tcp_tasks {
            t.abort();
        }
        Ok(())
    }
}
