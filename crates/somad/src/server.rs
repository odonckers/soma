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
    SubscriptionId, ThreadId, TurnId, WorkspaceId,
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
use crate::engram_bridge::{
    DisabledEngramConnector, EngramConnector, PostTurnWritebackInput, PrimeTurnInput,
    TurnPrimeOutcome, build_wire_engram_connector, prime_turn_context,
};
use crate::executor::{DeterministicRunner, RunExecutor};
use crate::fs_util::{ensure_private_dir, resolve_path, sha256_hex};
use crate::harness::{
    CancellationToken, HarnessEvent, HarnessPermissionMediator, HarnessSessionBinding,
    HarnessTurnRequest, PermissionDecision, PermissionRequest, adapter_for_profile,
    dispatch_harness_turn, effective_permission_mode,
};
use crate::store::{BroadcastEvent, EventStore};
use crate::transport::paired_tls::{HostTlsIdentity, PairingRegistry};
use crate::transport::peer_tls::PeerRegistry;
use crate::transport::unix::LocalUnixListener;
use crate::transport::{HANDSHAKE_DEADLINE, pre_auth_decoder, read_hello_frame, write_async_frame};
use crate::worktree::WorktreeManager;

/// Authenticated session context bound to a single wire connection.
#[derive(Debug, Clone)]
pub struct ConnectionContext {
    pub trust: TransportTrust,
    pub role: ConnectionRole,
    pub principal_id: String,
    pub principal_uuid: Uuid,
    pub scoped_bot: Option<AgentSlug>,
    pub delegators: Vec<AuthPrincipal>,
    pub capabilities: BTreeSet<Capability>,
}

pub(crate) fn map_err_tuple(code: ErrorCode, msg: &str) -> (ErrorCode, String) {
    (code, msg.to_owned())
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
        Capability::BotHarnessOverrides,
        Capability::EngramDocGateway,
        Capability::InviteOnboarding,
        Capability::FederatedCatalog,
        Capability::VaultOwnershipQuery,
        Capability::PolicyEpochFence,
        Capability::EngramTerminologyGateway,
        Capability::ExternalTrackers,
        Capability::ProfilesSpaces,
        Capability::GroupChatPairing,
        Capability::RunObservability,
    ]
    .into_iter()
    .collect()
}

/// Builds the configured `EngramConnector` from `somad.toml`, shared by `SomadNode::open`
/// and offline `soma peer revoke` so both always target the exact configured Engram endpoint.
pub fn build_engram_connector(
    config: &SomadConfig,
    config_base_dir: &Path,
    state_dir: &Path,
    signing_key: &HostSigningKey,
    engram_override: Option<Arc<dyn EngramConnector>>,
) -> Result<Arc<dyn EngramConnector>, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(custom) = engram_override {
        return Ok(custom);
    }
    if let Some(wire) =
        build_wire_engram_connector(config, config_base_dir, state_dir, signing_key.clone())?
    {
        Ok(wire)
    } else {
        Ok(Arc::new(DisabledEngramConnector))
    }
}

type ActivePeerConnMap = BTreeMap<Uuid, Vec<(u64, tokio::sync::oneshot::Sender<()>)>>;
type TurnDeltaBroadcast = (ThreadId, TurnId, ItemId, Option<BotId>, u32, String);

/// Server-held turn context bound to a bot's active execution.
#[derive(Debug, Clone)]
pub struct ActiveBotTurn {
    pub turn_id: TurnId,
    pub viewers: BTreeSet<AuthPrincipal>,
    pub delegators: Vec<AuthPrincipal>,
    pub workspace_id: Option<WorkspaceId>,
    pub taint: synapse::engram::TaintLabel,
}

/// Authorizes reading or mutating a bot's harness/provider override configuration.
///
/// Fails closed unless the caller is:
/// 1. On `TransportTrust::LocalUnixOwner` with `ConnectionRole::Operator`, zero `scoped_bot`,
///    and zero `delegators`.
/// 2. An authenticated local `PrincipalKind::Human`.
/// 3. Either the node owner (`owner.owner_id == ctx.principal_uuid` or member of `circle:owner`)
///    or a direct holder of `BotCapTier::Approve` on `target_bot_slug`.
pub fn authorize_bot_harness_admin(
    policy: &CompiledPolicy,
    owner: Option<&crate::config::OwnerRecord>,
    ctx: &ConnectionContext,
    target_bot_slug: &str,
) -> Result<(), &'static str> {
    if !can_perform_operator_action(
        ctx.trust,
        &ctx.role,
        PrivilegedOperatorAction::BotHarnessConfig,
    ) {
        return Err("bot harness config requires LocalUnixOwner operator connection");
    }
    if ctx.scoped_bot.is_some() {
        return Err("scoped bot connections may not access bot harness config");
    }
    if !ctx.delegators.is_empty() {
        return Err("delegated connections may not access bot harness config");
    }
    if !policy.humans_by_id.contains_key(&ctx.principal_uuid) {
        return Err("bot harness config requires an authenticated local human principal");
    }
    if owner.is_some_and(|o| o.owner_id == ctx.principal_uuid) {
        return Ok(());
    }
    let actor = AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid);
    if policy
        .circles
        .get("owner")
        .is_some_and(|members| members.contains(&actor))
    {
        return Ok(());
    }
    let has_direct_approve = policy.bot_grants.iter().any(|(subjects, targets, tier)| {
        *tier >= crate::config::BotCapTier::Approve
            && subjects.contains(&actor)
            && targets.contains(target_bot_slug)
    });
    if has_direct_approve {
        return Ok(());
    }
    Err("bot harness config requires node owner or direct approve grant on target bot")
}

fn harness_kind_wire(kind: crate::config::HarnessKindConfig) -> synapse::somad::HarnessKindWire {
    use crate::config::HarnessKindConfig;
    use synapse::somad::HarnessKindWire;
    match kind {
        HarnessKindConfig::Deterministic => HarnessKindWire::Deterministic,
        HarnessKindConfig::Antigravity => HarnessKindWire::Antigravity,
        HarnessKindConfig::Codex => HarnessKindWire::Codex,
        HarnessKindConfig::ClaudeCode => HarnessKindWire::ClaudeCode,
        HarnessKindConfig::Opencode => HarnessKindWire::Opencode,
        HarnessKindConfig::MistralVibe => HarnessKindWire::MistralVibe,
    }
}

#[allow(dead_code)]
fn build_bot_harness_config_view(
    cfg: &SomadConfig,
    bot_slug: &str,
    bot_id: BotId,
    policy_generation: u64,
) -> Option<synapse::somad::BotHarnessConfigView> {
    build_scoped_bot_harness_config_view(
        cfg,
        bot_slug,
        bot_id,
        policy_generation,
        synapse::somad::BotHarnessScope::MainChat,
        None,
        None,
    )
}

#[allow(clippy::too_many_lines)]
fn build_scoped_bot_harness_config_view(
    cfg: &SomadConfig,
    bot_slug: &str,
    bot_id: BotId,
    policy_generation: u64,
    scope: synapse::somad::BotHarnessScope,
    profile_id: Option<Uuid>,
    project_slug: Option<&str>,
) -> Option<synapse::somad::BotHarnessConfigView> {
    let bot = cfg.bots.get(bot_slug)?;
    let slug = AgentSlug::parse(bot_slug).ok()?;
    let active_profile_slug = profile_id
        .and_then(|pid| {
            cfg.profiles.iter().find_map(|(s, p)| {
                let id =
                    p.id.unwrap_or_else(|| crate::config::derive_profile_id(cfg.host.id, s));
                (id == pid).then_some(s.as_str())
            })
        })
        .or(bot.profile.as_deref());
    let is_internal = !matches!(scope, synapse::somad::BotHarnessScope::MainChat);
    let eff = crate::config::resolve_scoped_bot_harness_profile(
        cfg,
        bot_slug,
        active_profile_slug,
        project_slug,
        is_internal,
    );
    let harness_label = match &scope {
        synapse::somad::BotHarnessScope::MainChat => bot.harness.as_ref().map(|sel| match sel {
            crate::config::BotHarnessSelection::Name(name) => name.clone(),
            crate::config::BotHarnessSelection::Inline(_) => "inline".to_owned(),
        }),
        synapse::somad::BotHarnessScope::InternalRoutingDefault => bot
            .internal_routing_provider
            .as_ref()
            .and_then(|ov| ov.harness.clone()),
        synapse::somad::BotHarnessScope::InternalRoutingProject(_) => {
            if let (Some(ps), Some(proj)) = (active_profile_slug, project_slug) {
                cfg.profiles
                    .get(ps)
                    .and_then(|p| p.bots.get(bot_slug))
                    .and_then(|b| b.internal_routing_projects.get(proj))
                    .and_then(|ov| ov.harness.clone())
            } else {
                None
            }
        }
    };
    let bot_override = match &scope {
        synapse::somad::BotHarnessScope::MainChat => {
            bot.provider
                .as_ref()
                .map(|ov| synapse::somad::ProviderOverrideSummary {
                    command: ov.command.clone(),
                    args: ov.args.clone(),
                    env_keys: ov.env.keys().cloned().collect(),
                    model: ov.model.clone(),
                })
        }
        synapse::somad::BotHarnessScope::InternalRoutingDefault => bot
            .internal_routing_provider
            .as_ref()
            .map(|ov| synapse::somad::ProviderOverrideSummary {
                command: ov.provider.as_ref().and_then(|p| p.command.clone()),
                args: ov.provider.as_ref().and_then(|p| p.args.clone()),
                env_keys: ov
                    .provider
                    .as_ref()
                    .map(|p| p.env.keys().cloned().collect())
                    .unwrap_or_default(),
                model: ov
                    .model
                    .clone()
                    .or_else(|| ov.provider.as_ref().and_then(|p| p.model.clone())),
            }),
        synapse::somad::BotHarnessScope::InternalRoutingProject(_) => {
            if let (Some(ps), Some(proj)) = (active_profile_slug, project_slug) {
                cfg.profiles
                    .get(ps)
                    .and_then(|p| p.bots.get(bot_slug))
                    .and_then(|b| b.internal_routing_projects.get(proj))
                    .map(|ov| synapse::somad::ProviderOverrideSummary {
                        command: ov.provider.as_ref().and_then(|p| p.command.clone()),
                        args: ov.provider.as_ref().and_then(|p| p.args.clone()),
                        env_keys: ov
                            .provider
                            .as_ref()
                            .map(|p| p.env.keys().cloned().collect())
                            .unwrap_or_default(),
                        model: ov
                            .model
                            .clone()
                            .or_else(|| ov.provider.as_ref().and_then(|p| p.model.clone())),
                    })
            } else {
                None
            }
        }
    };
    let eff_cmd = eff.effective_command();
    let effective_model = eff.model.clone();
    let effective_provider = synapse::somad::ProviderOverrideSummary {
        command: eff_cmd,
        args: eff.args.clone(),
        env_keys: eff.env.keys().cloned().collect(),
        model: effective_model.clone(),
    };
    Some(synapse::somad::BotHarnessConfigView {
        bot_id,
        slug,
        policy_generation,
        scope,
        profile_id,
        profile: active_profile_slug.map(str::to_owned),
        harness: harness_label,
        effective_kind: harness_kind_wire(eff.kind),
        effective_model,
        bot_override,
        effective_provider,
    })
}

/// Shared runtime state for a running `soma` (Soma Node) instance.
pub struct SomadNode {
    pub state_dir: PathBuf,
    pub config_path: PathBuf,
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
    pub worktrees: Arc<WorktreeManager>,
    pub audit: Mutex<Option<AuditLedger>>,
    pub events_tx: broadcast::Sender<BroadcastEvent>,
    pub turn_deltas_tx: broadcast::Sender<TurnDeltaBroadcast>,
    pub thread_resync_tx: broadcast::Sender<(ThreadId, TurnId)>,
    pub failed_turns: RwLock<BTreeSet<TurnId>>,
    pub resync_tx: broadcast::Sender<(Uuid, ResyncReason)>,
    pub active_runs: Mutex<BTreeMap<synapse::ids::RunId, CancellationToken>>,
    pub approval_waiters: Mutex<
        BTreeMap<
            synapse::ids::ApprovalId,
            tokio::sync::oneshot::Sender<synapse::somad::ApprovalState>,
        >,
    >,
    pub thread_turn_locks: Mutex<BTreeMap<ThreadId, Arc<Mutex<()>>>>,
    pub bot_turn_locks: Mutex<BTreeMap<Uuid, Arc<Mutex<()>>>>,
    pub active_bot_turns: Mutex<BTreeMap<Uuid, Vec<ActiveBotTurn>>>,
    /// Active and queued turns inside `SessionKind::GroupRoom` threads (`INV-PAIR-03`).
    pub active_room_turns:
        Mutex<BTreeMap<ThreadId, BTreeMap<TurnId, crate::group_room::ActiveRoomTurn>>>,
    /// Ephemeral zero-WAL room presence (`thread_id -> canonical_principal_id -> (activity, expires_at, owner_conn_id)`).
    #[allow(clippy::type_complexity)]
    pub room_presence: RwLock<
        BTreeMap<
            ThreadId,
            BTreeMap<
                String,
                (
                    synapse::somad::RoomPresenceActivity,
                    tokio::time::Instant,
                    u64,
                ),
            >,
        >,
    >,
    /// Monotonic connection ID generator for presence ownership (#8).
    pub next_conn_id: std::sync::atomic::AtomicU64,
    /// Ephemeral broadcast channel for `SomadServerFrame::RoomPresence` (zero `fsync`).
    pub room_presence_tx: broadcast::Sender<synapse::somad::RoomPresenceFrame>,
    /// Live subscribed human viewers per `Thread` (used to include active `Observer`s in `V(R)`).
    pub live_thread_viewers: RwLock<BTreeMap<ThreadId, BTreeMap<u64, AuthPrincipal>>>,
    pub in_flight_handoffs: Mutex<BTreeSet<ItemId>>,
    pub active_peer_conns: Mutex<ActivePeerConnMap>,
    pub invites: Mutex<crate::invites::InviteStore>,
    pub tracker_coord: Arc<crate::tracker_sync::TrackerCoordinator>,
    pub secret_broker: Arc<dyn crate::tracker_secrets::SecretBroker>,
    pub trace_journal: Arc<crate::observability::TraceJournalManager>,
}

impl SomadNode {
    /// Initializes a `SomadNode` from validated config and persistent `<state_dir>`,
    /// defaulting `config_path` to `config_base_dir.join("somad.toml")`.
    pub fn open(
        config: SomadConfig,
        config_base_dir: &Path,
        state_dir: PathBuf,
        engram_override: Option<Arc<dyn EngramConnector>>,
        pairing_failure_delay: Duration,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        Self::open_with_config_path(
            config,
            config_base_dir,
            config_base_dir.join("somad.toml"),
            state_dir,
            engram_override,
            pairing_failure_delay,
        )
    }

    /// Initializes a `SomadNode` with an explicit `config_path` for atomic `0600` TOML
    /// persistence on Synapse config mutations (`ADR-0009`).
    #[allow(clippy::too_many_lines)]
    pub fn open_with_config_path(
        config: SomadConfig,
        config_base_dir: &Path,
        config_path: PathBuf,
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
        let invites = crate::invites::InviteStore::open(&state_dir)?;

        let engram = build_engram_connector(
            &config,
            config_base_dir,
            &state_dir,
            &signing_key,
            engram_override,
        )?;
        let worktrees = Arc::new(WorktreeManager::new(state_dir.clone(), &config.worktrees));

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
        let (turn_deltas_tx, _) = broadcast::channel(512);
        let (thread_resync_tx, _) = broadcast::channel(128);
        let (room_presence_tx, _) = broadcast::channel(512);
        let (resync_tx, _) = broadcast::channel(64);

        let secret_broker: Arc<dyn crate::tracker_secrets::SecretBroker> =
            Arc::new(crate::tracker_secrets::LocalSecretBroker::new());
        let tracker_coord = Arc::new(crate::tracker_sync::TrackerCoordinator::new());
        for (alias, tc) in &policy.trackers {
            if let Ok(provider) =
                crate::tracker_sync::build_provider_from_config(tc, secret_broker.as_ref())
            {
                for issue in store.state().issues.values() {
                    if let Some(ext_ref) = &issue.external_ref
                        && ext_ref.tracker_alias == *alias
                    {
                        provider.register_external_iid(&ext_ref.external_id, &ext_ref.display);
                    }
                }
                let prefix = format!("{alias}:");
                for (key, thread_id) in &store.state().external_comment_threads {
                    if let Some(ext_comment_id) = key.strip_prefix(&prefix) {
                        provider.register_comment_thread(ext_comment_id, thread_id);
                    }
                }
                tracker_coord.register_provider_sync(alias.clone(), provider);
            }
        }
        for project_id in policy.project_trackers.keys() {
            let mut cnt = 0u32;
            for iss in store.state().issues.values() {
                if iss.project_id == *project_id
                    && let Some(comments) = store.state().comments.get(&iss.issue_id)
                {
                    cnt = cnt.saturating_add(
                        u32::try_from(
                            comments
                                .iter()
                                .filter(|c| {
                                    c.sync_state == synapse::tracker::IssueSyncState::PendingPush
                                })
                                .count(),
                        )
                        .unwrap_or(u32::MAX),
                    );
                }
            }
            tracker_coord.set_pending_outbox_count_sync(*project_id, cnt);
        }
        let mut trace_cursor_key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut trace_cursor_key);
        let trace_journal = crate::observability::TraceJournalManager::open(
            &state_dir,
            config.observability.retention_secs,
            config.observability.max_bytes,
            trace_cursor_key,
        )?;
        let live_config = RwLock::new(config.clone());
        Ok(Arc::new(Self {
            state_dir,
            config_path,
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
            invites: Mutex::new(invites),
            engram,
            executor: Arc::new(DeterministicRunner),
            worktrees,
            audit: Mutex::new(audit),
            events_tx,
            turn_deltas_tx,
            thread_resync_tx,
            failed_turns: RwLock::new(BTreeSet::new()),
            resync_tx,
            active_runs: Mutex::new(BTreeMap::new()),
            approval_waiters: Mutex::new(BTreeMap::new()),
            thread_turn_locks: Mutex::new(BTreeMap::new()),
            bot_turn_locks: Mutex::new(BTreeMap::new()),
            active_bot_turns: Mutex::new(BTreeMap::new()),
            active_room_turns: Mutex::new(BTreeMap::new()),
            room_presence: RwLock::new(BTreeMap::new()),
            next_conn_id: std::sync::atomic::AtomicU64::new(1),
            room_presence_tx,
            live_thread_viewers: RwLock::new(BTreeMap::new()),
            in_flight_handoffs: Mutex::new(BTreeSet::new()),
            active_peer_conns: Mutex::new(BTreeMap::new()),
            tracker_coord,
            secret_broker,
            trace_journal,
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
                capabilities: BTreeSet::new(),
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
                capabilities: BTreeSet::new(),
            }
        };

        let server_hello = self.build_server_hello(&hello, &conn_ctx, None).await;
        let negotiated_caps = server_hello.capabilities.clone();
        let mut conn_ctx = conn_ctx;
        conn_ctx.capabilities = server_hello.capabilities.clone();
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
        self.run_authenticated_loop(stream, decoder, conn_ctx, negotiated_caps)
            .await;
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
                            capabilities: negotiate_capabilities(
                                &hello.requested_capabilities,
                                &somad_offered_capabilities(),
                            ),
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
                let policy = self.policy.read().await.clone();
                let (resolved_uuid, resolved_principal_id) = match record.person_id {
                    Some(pid) => {
                        let Some(slug) = policy.humans_by_id.get(&pid) else {
                            let err = ErrorFrame::connection(
                                ErrorCode::Unauthenticated,
                                "paired device person_id is no longer declared",
                            );
                            let _ = write_async_frame(
                                &mut stream,
                                &SomadServerFrame::Error(err),
                                MAX_HELLO_BYTES,
                            )
                            .await;
                            return;
                        };
                        (pid, format!("human:{slug}"))
                    }
                    None if self.config.mode == crate::config::DeploymentMode::Personal => {
                        let (_, owner_uuid) = self.owner_principal_identity().await;
                        (owner_uuid, format!("device:{}", record.device_id))
                    }
                    None => {
                        let err = ErrorFrame::connection(
                            ErrorCode::Unauthenticated,
                            "paired device missing person_id in non-personal mode",
                        );
                        let _ = write_async_frame(
                            &mut stream,
                            &SomadServerFrame::Error(err),
                            MAX_HELLO_BYTES,
                        )
                        .await;
                        return;
                    }
                };
                (
                    ConnectionContext {
                        trust: TransportTrust::PairedTls,
                        role: record.role,
                        principal_id: resolved_principal_id,
                        principal_uuid: resolved_uuid,
                        scoped_bot: None,
                        delegators: Vec::new(),
                        capabilities: negotiate_capabilities(
                            &hello.requested_capabilities,
                            &somad_offered_capabilities(),
                        ),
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
        let negotiated_caps = server_hello.capabilities.clone();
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
        self.run_authenticated_loop(stream, decoder, conn_ctx, negotiated_caps)
            .await;
    }

    pub async fn owner_principal_identity(&self) -> (String, Uuid) {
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
        negotiated_caps: BTreeSet<Capability>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        struct ActiveSub {
            target: SomadSubscriptionTarget,
            stream_cursor: Option<Sequence>,
            credits: CreditWindow,
            trace_task: Option<tokio::task::JoinHandle<()>>,
        }
        let mut subs: BTreeMap<SubscriptionId, ActiveSub> = BTreeMap::new();
        let (trace_out_tx, mut trace_out_rx) = tokio::sync::mpsc::channel::<SomadServerFrame>(256);
        let mut closed_turns: BTreeSet<TurnId> = BTreeSet::new();
        let conn_id = self
            .next_conn_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut conn_presence_threads: BTreeSet<ThreadId> = BTreeSet::new();
        let mut next_sub_id = 1u64;
        let mut events_rx = self.events_tx.subscribe();
        let mut deltas_rx = self.turn_deltas_tx.subscribe();
        let mut presence_rx = self.room_presence_tx.subscribe();
        let mut thread_resync_rx = self.thread_resync_tx.subscribe();
        let mut resync_rx = self.resync_tx.subscribe();
        let mut buf = [0u8; 8192];

        let clear_conn_presence = |node: Arc<Self>,
                                   threads: BTreeSet<ThreadId>,
                                   ctx_clone: ConnectionContext| async move {
            if threads.is_empty() {
                return;
            }
            let policy = node.policy.read().await.clone();
            let actor = Self::caller_auth_principal(&policy, &ctx_clone);
            let canonical = crate::authz::canonical_viewer_id(policy.host_id, &actor);
            for tid in threads {
                node.clear_room_presence_if_owner(tid, &canonical, conn_id)
                    .await;
            }
        };

        loop {
            tokio::select! {
                read_res = stream.read(&mut buf) => {
                    let n = match read_res {
                        Ok(0) | Err(_) => {
                            clear_conn_presence(Arc::clone(&self), conn_presence_threads, ctx.clone()).await;
                            break;
                        }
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
                                if let Some(removed) = subs.remove(&subscription_id)
                                    && let Some(handle) = removed.trace_task
                                {
                                    handle.abort();
                                }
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
                                if matches!(req.target, SomadSubscriptionTarget::Catalog { .. })
                                    && (!negotiated_caps.contains(&Capability::FederatedCatalog)
                                        || !negotiated_caps.contains(&Capability::PolicyEpochFence))
                                {
                                    let _ = write_async_frame(
                                        &mut stream,
                                        &SomadServerFrame::Error(ErrorFrame::request(
                                            req.id,
                                            ErrorCode::UnsupportedCapability,
                                            "catalog subscription requires federated_catalog and policy_epoch_fence",
                                            false,
                                        )),
                                        MAX_FRAME_BYTES,
                                    )
                                    .await;
                                    continue;
                                }
                                let sub_id = SubscriptionId(next_sub_id);
                                next_sub_id += 1;
                                let target = req.target.clone();
                                let initial_credits = req.initial_credits;
                                let mut trace_rx_handoff: Option<(
                                    u64,
                                    u64,
                                    broadcast::Receiver<crate::observability::TraceLiveUpdate>,
                                )> = None;
                                match Box::pin(self.handle_subscribe(
                                    &mut stream,
                                    &ctx,
                                    sub_id,
                                    req,
                                    &mut trace_rx_handoff,
                                )).await {
                                    Ok(cursor) => {
                                        let trace_task = if let SomadSubscriptionTarget::RunTrace {
                                            profile_id,
                                            target_host_id,
                                            run_id,
                                            selection_generation,
                                            ..
                                        } = target.clone()
                                        {
                                            let node_tr = Arc::clone(&self);
                                            let ctx_tr = ctx.clone();
                                            let tx_tr = trace_out_tx.clone();
                                            let mut seq_num = cursor.map_or(1, |s| s.0);
                                            trace_rx_handoff.map(|(min_run_seq, min_summary_rev, mut rx)| {
                                                tokio::spawn(async move {
                                                    loop {
                                                        match rx.recv().await {
                                                            Ok(update) => match update {
                                                            crate::observability::TraceLiveUpdate::Step { mutation, summary } => {
                                                                if mutation.run_seq <= min_run_seq {
                                                                    continue;
                                                                }
                                                                let prov = node_tr
                                                                    .trace_journal
                                                                    .get_state(run_id)
                                                                    .await
                                                                    .map(|s| s.provenance);
                                                                let Some(prov) = prov else {
                                                                    let _ = tx_tr.send(SomadServerFrame::Resync(ResyncFrame {
                                                                        subscription_id: sub_id,
                                                                        reason: ResyncReason::VisibilityRevoked,
                                                                        high_water: None,
                                                                    })).await;
                                                                    break;
                                                                };
                                                                let Ok(epochs) = crate::observability::service::authorize_trace_access(
                                                                    &node_tr,
                                                                    &ctx_tr,
                                                                    profile_id,
                                                                    target_host_id,
                                                                    &prov,
                                                                ).await else {
                                                                    let _ = tx_tr.send(SomadServerFrame::Resync(ResyncFrame {
                                                                        subscription_id: sub_id,
                                                                        reason: ResyncReason::VisibilityRevoked,
                                                                        high_water: None,
                                                                    })).await;
                                                                    break;
                                                                };
                                                                let previous = Sequence(seq_num);
                                                                seq_num = seq_num.saturating_add(1);
                                                                let cur = Sequence(seq_num);
                                                                if tx_tr.send(SomadServerFrame::Event(EventEnvelope {
                                                                    subscription_id: sub_id,
                                                                    sequence: cur,
                                                                    previous: Some(previous),
                                                                    body: synapse::somad::SomadEvent::RunStepUpdated {
                                                                        profile_id,
                                                                        target_host_id,
                                                                        run_id,
                                                                        selection_generation,
                                                                        mutation: Box::new(mutation),
                                                                        summary: Some(summary),
                                                                        evaluated_epochs: epochs,
                                                                    },
                                                                })).await.is_err() {
                                                                    break;
                                                                }
                                                            }
                                                            crate::observability::TraceLiveUpdate::Summary { through_run_seq, summary } => {
                                                                if summary.summary_revision <= min_summary_rev {
                                                                    continue;
                                                                }
                                                                let prov = node_tr
                                                                    .trace_journal
                                                                    .get_state(run_id)
                                                                    .await
                                                                    .map(|s| s.provenance);
                                                                let Some(prov) = prov else {
                                                                    let _ = tx_tr.send(SomadServerFrame::Resync(ResyncFrame {
                                                                        subscription_id: sub_id,
                                                                        reason: ResyncReason::VisibilityRevoked,
                                                                        high_water: None,
                                                                    })).await;
                                                                    break;
                                                                };
                                                                let Ok(epochs) = crate::observability::service::authorize_trace_access(
                                                                    &node_tr,
                                                                    &ctx_tr,
                                                                    profile_id,
                                                                    target_host_id,
                                                                    &prov,
                                                                ).await else {
                                                                    let _ = tx_tr.send(SomadServerFrame::Resync(ResyncFrame {
                                                                        subscription_id: sub_id,
                                                                        reason: ResyncReason::VisibilityRevoked,
                                                                        high_water: None,
                                                                    })).await;
                                                                    break;
                                                                };
                                                                let previous = Sequence(seq_num);
                                                                seq_num = seq_num.saturating_add(1);
                                                                let cur = Sequence(seq_num);
                                                                if tx_tr.send(SomadServerFrame::Event(EventEnvelope {
                                                                    subscription_id: sub_id,
                                                                    sequence: cur,
                                                                    previous: Some(previous),
                                                                    body: synapse::somad::SomadEvent::RunTraceSummaryUpdated {
                                                                        profile_id,
                                                                        target_host_id,
                                                                        run_id,
                                                                        selection_generation,
                                                                        through_run_seq,
                                                                        summary,
                                                                        evaluated_epochs: epochs,
                                                                    },
                                                                })).await.is_err() {
                                                                    break;
                                                                }
                                                            }
                                                            crate::observability::TraceLiveUpdate::Expired { .. }
                                                            | crate::observability::TraceLiveUpdate::SourceAdded { .. } => {
                                                                let prov = node_tr
                                                                    .trace_journal
                                                                    .get_state(run_id)
                                                                    .await
                                                                    .map(|s| s.provenance);
                                                                let still_ok = match prov {
                                                                    Some(p) => crate::observability::service::authorize_trace_access(
                                                                        &node_tr,
                                                                        &ctx_tr,
                                                                        profile_id,
                                                                        target_host_id,
                                                                        &p,
                                                                    ).await.is_ok(),
                                                                    None => false,
                                                                };
                                                                if !still_ok {
                                                                    let _ = tx_tr.send(SomadServerFrame::Resync(ResyncFrame {
                                                                        subscription_id: sub_id,
                                                                        reason: ResyncReason::VisibilityRevoked,
                                                                        high_water: None,
                                                                    })).await;
                                                                    break;
                                                                }
                                                            }
                                                            },
                                                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                                                let _ = tx_tr.send(SomadServerFrame::Resync(ResyncFrame {
                                                                    subscription_id: sub_id,
                                                                    reason: ResyncReason::Behind,
                                                                    high_water: None,
                                                                })).await;
                                                                break;
                                                            }
                                                            Err(broadcast::error::RecvError::Closed) => break,
                                                        }
                                                    }
                                                })
                                            })
                                        } else {
                                            None
                                        };
                                        subs.insert(
                                            sub_id,
                                            ActiveSub {
                                                target,
                                                stream_cursor: cursor,
                                                credits: CreditWindow::new(initial_credits),
                                                trace_task,
                                            },
                                        );
                                    }
                                    Err(err_frame) => {
                                        let _ = write_async_frame(&mut stream, &SomadServerFrame::Error(err_frame), MAX_FRAME_BYTES).await;
                                    }
                                }
                            }
                            SomadClientFrame::Request(env) => {
                                let cap_err = match &env.body {
                                    SomadRequest::CreateInvite { .. }
                                    | SomadRequest::RevokeInvite { .. }
                                    | SomadRequest::AcceptInvite { .. }
                                    | SomadRequest::GetInviteReceipt { .. }
                                        if !negotiated_caps
                                            .contains(&Capability::InviteOnboarding) =>
                                    {
                                        Some("invite onboarding capability not negotiated")
                                    }
                                    SomadRequest::GetCatalog { .. }
                                    | SomadRequest::ResolveCatalogEntry { .. }
                                        if !negotiated_caps
                                            .contains(&Capability::FederatedCatalog)
                                            || !negotiated_caps
                                                .contains(&Capability::PolicyEpochFence) =>
                                    {
                                        Some("federated_catalog and policy_epoch_fence required")
                                    }
                                    SomadRequest::ListVaults { .. }
                                        if !negotiated_caps
                                            .contains(&Capability::VaultOwnershipQuery)
                                            || !negotiated_caps
                                                .contains(&Capability::PolicyEpochFence) =>
                                    {
                                        Some("vault_ownership_query and policy_epoch_fence required")
                                    }
                                    SomadRequest::SyncProject { .. }
                                    | SomadRequest::ListCreateIntents { .. }
                                    | SomadRequest::ResolveCreateIntent { .. }
                                        if !negotiated_caps
                                            .contains(&Capability::ExternalTrackers) =>
                                    {
                                        Some("external_trackers capability required")
                                    }
                                    SomadRequest::CreateGroupRoom { .. }
                                    | SomadRequest::UpdateGroupRoom { .. }
                                    | SomadRequest::AddRoomMember { .. }
                                    | SomadRequest::UpdateRoomMember { .. }
                                    | SomadRequest::RemoveRoomMember { .. }
                                    | SomadRequest::AddRoomBot { .. }
                                    | SomadRequest::RemoveRoomBot { .. }
                                    | SomadRequest::GetRoomRoster { .. }
                                    | SomadRequest::SetRoomPresence { .. }
                                        if !negotiated_caps
                                            .contains(&Capability::GroupChatPairing) =>
                                    {
                                        Some("group_chat_pairing capability required")
                                    }
                                    SomadRequest::GetRunTrace { .. }
                                    | SomadRequest::GetRunStepPayload { .. }
                                    | SomadRequest::SearchRunTrace { .. }
                                    | SomadRequest::ResolveRoutingReceiptTrace { .. }
                                        if !negotiated_caps
                                            .contains(&Capability::RunObservability) =>
                                    {
                                        Some("run_observability capability required")
                                    }
                                    _ => None,
                                };
                                if let Some(msg) = cap_err {
                                    let _ = write_async_frame(
                                        &mut stream,
                                        &SomadServerFrame::Error(ErrorFrame::request(
                                            env.id,
                                            ErrorCode::UnsupportedCapability,
                                            msg,
                                            false,
                                        )),
                                        MAX_FRAME_BYTES,
                                    )
                                    .await;
                                    continue;
                                }
                                if let SomadRequest::SetRoomPresence { thread_id, .. } = &env.body {
                                    conn_presence_threads.insert(*thread_id);
                                }
                                match Box::pin(self.handle_request_with_conn(&ctx, env.id, env.body, conn_id)).await {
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
                                                            bot_id: None,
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
                Some(frame) = trace_out_rx.recv() => {
                    if write_async_frame(&mut stream, &frame, MAX_FRAME_BYTES).await.is_err() {
                        break;
                    }
                }
                resync_thread_res = thread_resync_rx.recv() => {
                    let Ok((thread_id, failed_turn_id)) = resync_thread_res else { continue };
                    if closed_turns.len() > 1024 {
                        closed_turns.clear();
                    }
                    closed_turns.insert(failed_turn_id);
                    let policy = self.policy.read().await.clone();
                    let actor = Self::caller_auth_principal(&policy, &ctx);
                    let target = SomadSubscriptionTarget::Thread { thread_id };
                    let include_tainted = can_read_peer_tainted_thread(true, &ctx.role, false);
                    let mut out_frames = Vec::new();
                    let built = {
                        let store = self.store.read().await;
                        if Self::is_target_authorized(&policy, &ctx, &actor, &store, &target) {
                            store
                                .build_snapshot(
                                    &target,
                                    Vec::new(),
                                    Vec::new(),
                                    ctx.principal_uuid,
                                    include_tainted,
                                )
                                .ok()
                                .map(|snap| (snap, store.high_water()))
                        } else {
                            None
                        }
                    };
                    if let Some((mut snapshot, at_seq)) = built {
                        self.decorate_thread_snapshot(&policy, &actor, &mut snapshot).await;
                        for (&sid, sub) in &mut subs {
                            if sub.target == target {
                                sub.stream_cursor = at_seq;
                                out_frames.push(SomadServerFrame::Snapshot(SnapshotEnvelope {
                                    subscription_id: sid,
                                    at_sequence: at_seq,
                                    body: snapshot.clone(),
                                }));
                            }
                        }
                    }
                    for frame in out_frames {
                        if write_async_frame(&mut stream, &frame, MAX_FRAME_BYTES).await.is_err() {
                            return;
                        }
                    }
                }
                presence_res = presence_rx.recv() => {
                    let Ok(frame) = presence_res else {
                        continue;
                    };
                    let has_sub = subs.values().any(|sub| {
                        sub.target == (SomadSubscriptionTarget::Thread { thread_id: frame.thread_id })
                    });
                    if has_sub
                        && write_async_frame(
                            &mut stream,
                            &SomadServerFrame::RoomPresence(frame),
                            MAX_FRAME_BYTES,
                        )
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                delta_res = deltas_rx.recv() => {
                    let Ok((thread_id, turn_id, item_id, bot_id, chunk_index, text_delta)) = delta_res else {
                        continue;
                    };
                    if closed_turns.contains(&turn_id) {
                        continue;
                    }
                    let is_closed = self.failed_turns.read().await.contains(&turn_id) || {
                        let store = self.store.read().await;
                        store
                            .state()
                            .turns
                            .get(&thread_id)
                            .is_some_and(|turns| turns.iter().any(|t| t.turn_id == turn_id))
                    };
                    if is_closed {
                        if closed_turns.len() > 1024 {
                            closed_turns.clear();
                        }
                        closed_turns.insert(turn_id);
                        continue;
                    }
                    let mut out_deltas = Vec::new();
                    for (&sid, sub) in &mut subs {
                        if sub.target == (SomadSubscriptionTarget::Thread { thread_id })
                            && sub.credits.try_consume_delta()
                        {
                            out_deltas.push(SomadServerFrame::TurnDelta(TurnDeltaFrame {
                                subscription_id: sid,
                                thread_id,
                                turn_id,
                                item_id,
                                bot_id,
                                chunk_index,
                                text_delta: text_delta.clone(),
                            }));
                        }
                    }
                    for frame in out_deltas {
                        if write_async_frame(&mut stream, &frame, MAX_FRAME_BYTES).await.is_err() {
                            return;
                        }
                    }
                }
                evt_res = events_rx.recv() => {
                    let Ok(evt) = evt_res else { continue };
                    if let synapse::somad::SomadEvent::TurnCommitted { turn_id, .. } = evt.event {
                        if closed_turns.len() > 1024 {
                            closed_turns.clear();
                        }
                        closed_turns.insert(turn_id);
                    }
                    let mut policy = self.policy.read().await.clone();
                    let actor = Self::caller_auth_principal(&policy, &ctx);
                    let mut out_frames = Vec::new();
                    let mut revoked_subs = Vec::new();
                    {
                        let mut store = self.store.read().await;
                        for (&sub_id, sub) in &mut subs {
                            if let synapse::somad::SomadEvent::RunUpdated { run } = &evt.event
                                && let SomadSubscriptionTarget::BotInspector {
                                    profile_id,
                                    target_host_id,
                                    bot_id,
                                    selection_generation,
                                    selection:
                                        synapse::somad::InspectorSelection::Task {
                                            task_id,
                                            ..
                                        },
                                } = &sub.target
                                && *bot_id == run.bot_id
                                && *task_id == run.issue_id
                            {
                                let pid = *profile_id;
                                let thid = *target_host_id;
                                let bid = *bot_id;
                                let sgen = *selection_generation;
                                let sel = synapse::somad::InspectorSelection::Task {
                                    task_id: *task_id,
                                    run_id: None,
                                };
                                let previous = sub.stream_cursor;
                                if previous.is_some_and(|p| evt.sequence <= p) {
                                    continue;
                                }
                                sub.stream_cursor = Some(evt.sequence);
                                drop(store);
                                drop(policy);
                                if let Ok(data) =
                                    crate::profiles_spaces::build_bot_inspector_snapshot(
                                        self.as_ref(),
                                        &ctx,
                                        pid,
                                        thid,
                                        bid,
                                        sgen,
                                        sel,
                                    )
                                    .await
                                {
                                    out_frames.push(SomadServerFrame::Event(EventEnvelope {
                                        subscription_id: sub_id,
                                        sequence: evt.sequence,
                                        previous,
                                        body: synapse::somad::SomadEvent::BotInspectorUpdated {
                                            snapshot: Box::new(data),
                                        },
                                    }));
                                }
                                policy = self.policy.read().await.clone();
                                store = self.store.read().await;
                                continue;
                            }
                            if let synapse::somad::SomadEvent::RunLogAppended { line } = &evt.event
                                && let SomadSubscriptionTarget::BotInspector {
                                    bot_id,
                                    selection:
                                        synapse::somad::InspectorSelection::Task { task_id, .. },
                                    ..
                                } = &sub.target
                                && store
                                    .state()
                                    .runs
                                    .get(&line.run_id)
                                    .is_some_and(|r| r.bot_id == *bot_id && r.issue_id == *task_id)
                            {
                                let previous = sub.stream_cursor;
                                if previous.is_some_and(|p| evt.sequence <= p) {
                                    continue;
                                }
                                sub.stream_cursor = Some(evt.sequence);
                                out_frames.push(SomadServerFrame::Event(EventEnvelope {
                                    subscription_id: sub_id,
                                    sequence: evt.sequence,
                                    previous,
                                    body: evt.event.clone(),
                                }));
                                continue;
                            }
                            if !evt.target_hint.matches(&sub.target) {
                                continue;
                            }
                            if let synapse::somad::SomadEvent::CatalogUpdated {
                                space_id: None,
                                layout_revision: event_layout_rev,
                                favorites: evt_favs,
                                profile_id: evt_pid,
                                changed,
                                bot: None,
                                ..
                            } = &evt.event
                                && let Some(target_bid) = changed.first().and_then(|c| c.bot_id)
                                && let SomadSubscriptionTarget::Catalog {
                                    profile_id,
                                    workspaces_by_host,
                                } = &sub.target
                                && evt_pid.is_none_or(|p| Some(p) == *profile_id)
                            {
                                let pid = *profile_id;
                                let wbh = workspaces_by_host.clone();
                                let event_layout_rev = *event_layout_rev;
                                let evt_favs = evt_favs.clone();
                                let previous = sub.stream_cursor;
                                if previous.is_some_and(|p| evt.sequence <= p) {
                                    continue;
                                }
                                sub.stream_cursor = Some(evt.sequence);
                                drop(store);
                                drop(policy);
                                if let Ok((
                                    SomadResponse::Catalog {
                                        bots,
                                        layout_revision,
                                        ..
                                    },
                                    _,
                                )) = Box::pin(self.handle_request(
                                    &ctx,
                                    RequestId(0),
                                    SomadRequest::GetCatalog {
                                        profile_id: pid,
                                        workspaces_by_host: wbh,
                                        include_offline: true,
                                    },
                                ))
                                .await
                                    && let Some(fresh_bot) =
                                        bots.into_iter().find(|b| b.bot_id == target_bid)
                                {
                                    let pgen = fresh_bot.policy_generation;
                                    let h_id = fresh_bot.host_id;
                                    out_frames.push(SomadServerFrame::Event(EventEnvelope {
                                        subscription_id: sub_id,
                                        sequence: evt.sequence,
                                        previous,
                                        body: synapse::somad::SomadEvent::CatalogUpdated {
                                            host_id: h_id,
                                            policy_generation: pgen,
                                            issuer_host_id: Some(h_id),
                                            profile_id: pid,
                                            space_id: None,
                                            layout_revision: event_layout_rev
                                                .or(Some(layout_revision)),
                                            favorites: evt_favs,
                                            spaces: None,
                                            changed: Vec::new(),
                                            host: None,
                                            bot: Some(Box::new(fresh_bot)),
                                            squad: None,
                                            vault: None,
                                        },
                                    }));
                                }
                                policy = self.policy.read().await.clone();
                                store = self.store.read().await;
                                continue;
                            }
                            if let (
                                synapse::somad::SomadEvent::CatalogUpdated {
                                    profile_id: Some(evt_pid),
                                    ..
                                },
                                SomadSubscriptionTarget::Catalog {
                                    profile_id: Some(sub_pid),
                                    ..
                                },
                            ) = (&evt.event, &sub.target)
                                && evt_pid != sub_pid
                            {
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
                            let event_body = match &evt.event {
                                synapse::somad::SomadEvent::CommentAdded { comment }
                                    if !Self::can_view_comment(
                                        &policy,
                                        &ctx,
                                        &actor,
                                        &store,
                                        comment,
                                    ) =>
                                {
                                    continue;
                                }
                                synapse::somad::SomadEvent::ProjectUpdated { project } => {
                                    synapse::somad::SomadEvent::ProjectUpdated {
                                        project: Self::decorate_project_for_caller(
                                            &policy, &ctx, &actor, &store, project,
                                        ),
                                    }
                                }
                                synapse::somad::SomadEvent::TeamMoved { .. }
                                    if matches!(
                                        sub.target,
                                        SomadSubscriptionTarget::Catalog { .. }
                                    ) =>
                                {
                                    if let SomadSubscriptionTarget::Catalog {
                                        profile_id,
                                        workspaces_by_host,
                                    } = &sub.target
                                    {
                                        let pid = *profile_id;
                                        let wbh = workspaces_by_host.clone();
                                        drop(store);
                                        drop(policy);
                                        if let Ok((
                                            SomadResponse::Catalog {
                                                catalog_revision,
                                                hosts,
                                                workspaces,
                                                spaces,
                                                squads,
                                                bots,
                                                vaults,
                                                ..
                                            },
                                            _,
                                        )) = Box::pin(self.handle_request(
                                            &ctx,
                                            RequestId(0),
                                            SomadRequest::GetCatalog {
                                                profile_id: pid,
                                                workspaces_by_host: wbh,
                                                include_offline: true,
                                            },
                                        ))
                                        .await
                                        {
                                            out_frames.push(SomadServerFrame::Snapshot(
                                                SnapshotEnvelope {
                                                    subscription_id: sub_id,
                                                    at_sequence: Some(evt.sequence),
                                                    body: SomadSnapshot::Catalog {
                                                        catalog_revision,
                                                        profile_id: None,
                                                        layout_revision: 0,
                                                        hosts,
                                                        workspaces,
                                                        favorites: Vec::new(),
                                                        spaces,
                                                        squads,
                                                        bots,
                                                        vaults,
                                                    },
                                                },
                                            ));
                                        }
                                        policy = self.policy.read().await.clone();
                                        store = self.store.read().await;
                                        continue;
                                    }
                                    continue;
                                }
                                synapse::somad::SomadEvent::GroupRoomRosterChanged {
                                    thread_id,
                                    ..
                                } => {
                                    let target = SomadSubscriptionTarget::Thread {
                                        thread_id: *thread_id,
                                    };
                                    let built = store
                                        .build_snapshot(
                                            &target,
                                            Vec::new(),
                                            Vec::new(),
                                            ctx.principal_uuid,
                                            can_read_peer_tainted_thread(true, &ctx.role, false),
                                        )
                                        .ok();
                                    drop(store);
                                    if let Some(mut snap) = built {
                                        self.decorate_thread_snapshot(&policy, &actor, &mut snap)
                                            .await;
                                        sub.stream_cursor = Some(evt.sequence);
                                        out_frames.push(SomadServerFrame::Snapshot(
                                            SnapshotEnvelope {
                                                subscription_id: sub_id,
                                                at_sequence: Some(evt.sequence),
                                                body: snap,
                                            },
                                        ));
                                    }
                                    policy = self.policy.read().await.clone();
                                    store = self.store.read().await;
                                    continue;
                                }
                                other => other.clone(),
                            };
                            sub.stream_cursor = Some(evt.sequence);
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

    #[allow(clippy::too_many_lines)]
    async fn handle_subscribe<S: AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: &mut S,
        ctx: &ConnectionContext,
        subscription_id: SubscriptionId,
        req: SomadSubscribeRequest,
        trace_rx_handoff: &mut Option<(
            u64,
            u64,
            broadcast::Receiver<crate::observability::TraceLiveUpdate>,
        )>,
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
        let is_group_room_sub = matches!(&req.target, SomadSubscriptionTarget::Thread { thread_id } if matches!(store.state().sessions.get(thread_id).map(|s| &s.kind), Some(SessionKind::GroupRoom { .. })));
        let plan = if matches!(req.target, SomadSubscriptionTarget::RunTrace { .. })
            || ((matches!(req.target, SomadSubscriptionTarget::Catalog { .. })
                || is_group_room_sub)
                && is_visible)
        {
            // Always send a fresh RunTrace/Catalog/GroupRoom snapshot on resume so trace
            // streams never route through unrelated EventStore sequences or skip changes.
            ServerResumePlan::SnapshotAt {
                snapshot_at: hw,
                reason: ResyncReason::Behind,
            }
        } else {
            evaluate_server_resume(req.after, min_retained, hw, is_visible)
        };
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
                    if let Some(target_principal) = evt.inbox_principal
                        && target_principal != ctx.principal_uuid
                    {
                        continue;
                    }
                    if let synapse::somad::SomadEvent::CommentAdded { comment } = &evt.event
                        && !Self::can_view_comment(&policy, ctx, &actor, &store, comment)
                    {
                        continue;
                    }
                    if let SomadSubscriptionTarget::Thread { thread_id } = &req.target
                        && let synapse::somad::SomadEvent::TurnCommitted { conf_audience, .. } =
                            &evt.event
                        && let Some(session) = store.state().sessions.get(thread_id)
                        && let SessionKind::GroupRoom {
                            history_visibility,
                            human_members,
                            ..
                        } = &session.kind
                    {
                        let Some(member) = human_members.iter().find(|m| {
                            crate::group_room::principal_ref_to_auth(&m.principal) == actor
                        }) else {
                            continue;
                        };
                        if *history_visibility == synapse::somad::HistoryVisibilityMode::FromJoin
                            && evt.sequence.0 < member.join_sequence
                        {
                            continue;
                        }
                        if !conf_audience.is_empty() {
                            let live_obs = self.live_room_observers(*thread_id).await;
                            let v_now_ids: BTreeSet<String> =
                                crate::group_room::room_viewers(human_members, &live_obs)
                                    .iter()
                                    .map(|p| crate::authz::canonical_viewer_id(policy.host_id, p))
                                    .collect();
                            if !v_now_ids.is_subset(conf_audience)
                                && *history_visibility
                                    != synapse::somad::HistoryVisibilityMode::FullRoomHistory
                            {
                                continue;
                            }
                        }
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
                let mut snapshot = if let SomadSubscriptionTarget::Catalog {
                    profile_id,
                    workspaces_by_host,
                } = &req.target
                {
                    let pid = *profile_id;
                    let wbh = workspaces_by_host.clone();
                    drop(store);
                    let (resp, _) = Box::pin(self.handle_request(
                        ctx,
                        req.id,
                        SomadRequest::GetCatalog {
                            profile_id: pid,
                            workspaces_by_host: wbh,
                            include_offline: true,
                        },
                    ))
                    .await?;
                    match resp {
                        SomadResponse::Catalog {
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
                        } => SomadSnapshot::Catalog {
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
                        _ => {
                            return Err(ErrorFrame::request(
                                req.id,
                                ErrorCode::Internal,
                                "unexpected catalog snapshot response",
                                false,
                            ));
                        }
                    }
                } else if let SomadSubscriptionTarget::RunTrace {
                    profile_id,
                    target_host_id,
                    run_id,
                    selection_generation,
                    after_run_seq,
                    after_summary_revision,
                } = req.target
                {
                    drop(store);
                    if !ctx.capabilities.contains(&Capability::RunObservability) {
                        return Err(ErrorFrame::request(
                            req.id,
                            ErrorCode::UnsupportedCapability,
                            "run_observability capability required",
                            false,
                        ));
                    }
                    let (maybe_state, rx_opt) = match self.trace_journal.subscribe(run_id).await {
                        Some((s, rx)) => (Some(s), Some(rx)),
                        None => (None, None),
                    };
                    let (summary, retention, through_run_seq, evaluated_epochs, replay_muts) =
                        if let Some(state) = maybe_state {
                            let epochs = crate::observability::service::authorize_trace_access(
                                self,
                                ctx,
                                profile_id,
                                target_host_id,
                                &state.provenance,
                            )
                            .await
                            .map_err(|e| ErrorFrame::request(req.id, e.code, &e.message, false))?;
                            let muts = state.mutations_after(after_run_seq);
                            (
                                state.build_summary(),
                                self.trace_journal.retention_info(false).await,
                                state.through_run_seq,
                                epochs,
                                muts,
                            )
                        } else {
                            let Some((prov, _trace_id, _gen)) =
                                self.trace_journal.get_expired_tombstone(run_id).await
                            else {
                                return Err(ErrorFrame::request(
                                    req.id,
                                    ErrorCode::NotFound,
                                    "trace not found",
                                    false,
                                ));
                            };
                            let epochs = crate::observability::service::authorize_trace_access(
                                self,
                                ctx,
                                profile_id,
                                target_host_id,
                                &prov,
                            )
                            .await
                            .map_err(|e| ErrorFrame::request(req.id, e.code, &e.message, false))?;
                            (
                                synapse::somad::RunTraceSummary {
                                    summary_revision: 1,
                                    coverage: synapse::somad::TraceCoverage::Unavailable,
                                    otlp_export_coverage: None,
                                    status: synapse::somad::TraceRunStatus::Expired,
                                    total_ms: None,
                                    model_ms: None,
                                    tools_ms: None,
                                    slowest_step_id: None,
                                    step_count: 0,
                                    files_changed: None,
                                    lines_added: None,
                                    lines_removed: None,
                                    commands_count: None,
                                    tokens_in: None,
                                    tokens_out: None,
                                    tokens_cached: None,
                                    total_tokens: None,
                                    cached_percent: None,
                                    cost_status: synapse::somad::CostStatusWire::Unreported,
                                    cost_usd: None,
                                },
                                self.trace_journal.retention_info(true).await,
                                0,
                                epochs,
                                Vec::new(),
                            )
                        };
                    let resumed = after_run_seq > 0 || after_summary_revision.is_some();
                    let ack = SomadServerFrame::Subscribed {
                        id: req.id,
                        ack: SubscribedAck {
                            subscription_id,
                            resumed,
                        },
                    };
                    let _ = write_async_frame(stream, &ack, MAX_FRAME_BYTES).await;
                    let snap_frame = SomadServerFrame::Snapshot(SnapshotEnvelope {
                        subscription_id,
                        at_sequence: Some(Sequence(1)),
                        body: SomadSnapshot::RunTrace {
                            profile_id,
                            target_host_id,
                            run_id,
                            selection_generation,
                            through_run_seq,
                            summary: summary.clone(),
                            retention,
                            evaluated_epochs: evaluated_epochs.clone(),
                        },
                    });
                    let _ = write_async_frame(stream, &snap_frame, MAX_FRAME_BYTES).await;
                    let mut seq_num = 1u64;
                    for mutation in replay_muts {
                        let prev = Sequence(seq_num);
                        seq_num = seq_num.saturating_add(1);
                        let cur = Sequence(seq_num);
                        let evt = SomadServerFrame::Event(EventEnvelope {
                            subscription_id,
                            sequence: cur,
                            previous: Some(prev),
                            body: synapse::somad::SomadEvent::RunStepUpdated {
                                profile_id,
                                target_host_id,
                                run_id,
                                selection_generation,
                                mutation: Box::new(mutation),
                                summary: Some(summary.clone()),
                                evaluated_epochs: evaluated_epochs.clone(),
                            },
                        });
                        let _ = write_async_frame(stream, &evt, MAX_FRAME_BYTES).await;
                    }
                    if let Some(rx) = rx_opt {
                        *trace_rx_handoff = Some((through_run_seq, summary.summary_revision, rx));
                    }
                    return Ok(Some(Sequence(seq_num)));
                } else if let SomadSubscriptionTarget::BotInspector {
                    profile_id,
                    target_host_id,
                    bot_id,
                    selection_generation,
                    ref selection,
                } = req.target
                {
                    drop(store);
                    let data = crate::profiles_spaces::build_bot_inspector_snapshot(
                        self,
                        ctx,
                        profile_id,
                        target_host_id,
                        bot_id,
                        selection_generation,
                        selection.clone(),
                    )
                    .await
                    .map_err(|(code, msg)| ErrorFrame::request(req.id, code, &msg, false))?;
                    SomadSnapshot::BotInspector { snapshot: data }
                } else {
                    store
                        .build_snapshot(
                            &req.target,
                            hosts,
                            bots,
                            ctx.principal_uuid,
                            include_peer_tainted,
                        )
                        .map_err(|code| {
                            ErrorFrame::request(req.id, code, "snapshot failed", false)
                        })?
                };
                if matches!(snapshot, SomadSnapshot::Thread { .. }) {
                    self.decorate_thread_snapshot(&policy, &actor, &mut snapshot)
                        .await;
                }
                match &mut snapshot {
                    SomadSnapshot::Workspace { projects, .. } => {
                        let store = self.store.read().await;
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
                            if p.tracker_binding.is_some() {
                                p.tracker_health =
                                    Some(self.tracker_coord.get_health(p.project_id).await);
                            }
                        }
                    }
                    SomadSnapshot::Project { project, .. } => {
                        let store = self.store.read().await;
                        *project = Self::decorate_project_for_caller(
                            &policy, ctx, &actor, &store, project,
                        );
                        if project.tracker_binding.is_some() {
                            project.tracker_health =
                                Some(self.tracker_coord.get_health(project.project_id).await);
                        }
                    }
                    SomadSnapshot::Issue { comments, .. } => {
                        let store = self.store.read().await;
                        comments
                            .retain(|c| Self::can_view_comment(&policy, ctx, &actor, &store, c));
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
        self: &Arc<Self>,
        ctx: &ConnectionContext,
        id: RequestId,
        req: SomadRequest,
    ) -> Result<SomadResponse, ErrorFrame> {
        Box::pin(self.handle_request(ctx, id, req))
            .await
            .map(|(resp, _)| resp)
    }

    async fn finish_invite_activation(
        &self,
        id: RequestId,
        host_id: Uuid,
        sender_host_id: HostId,
        command_id: synapse::ids::CommandId,
        receipt: &crate::invites::InviteReceiptRecord,
    ) -> Result<(u64, Option<crate::invites::InviteRecord>), ErrorFrame> {
        let map_err = |code: ErrorCode, msg: &str| ErrorFrame::request(id, code, msg, false);
        let _reload_guard = self.policy_reload_lock.lock().await;
        let (pending_bump, pending_ack) = {
            let invites = self.invites.lock().await;
            match invites.get_receipt(sender_host_id, command_id) {
                Some(r) => (r.pending_epoch_bump, r.pending_engram_ack),
                None => return Err(map_err(ErrorCode::NotFound, "invite receipt not found")),
            }
        };
        let effective_gen = if pending_bump {
            let new_gen = {
                let mut epoch = self.epoch_store.lock().await;
                epoch
                    .bump_for_activation(receipt.dedup_id)
                    .map_err(|_e| map_err(ErrorCode::Internal, "bump epoch failed"))?
            };
            let current_live_gen = self.policy.read().await.policy_generation;
            let target_gen = current_live_gen.max(new_gen);
            if target_gen > current_live_gen {
                let live_cfg = self.live_config.read().await.clone();
                if let Ok(recompiled) =
                    CompiledPolicy::compile(&live_cfg, self.owner.as_ref(), target_gen)
                {
                    *self.policy.write().await = Arc::new(recompiled);
                }
            }
            self.invites
                .lock()
                .await
                .mark_epoch_bumped(receipt.dedup_id)
                .map_err(|_e| map_err(ErrorCode::Internal, "persist invite epoch bump failed"))?;
            target_gen
        } else {
            self.policy.read().await.policy_generation
        };
        if pending_ack {
            if !self.engram.is_disabled() {
                let acked = self
                    .engram
                    .invalidate_policy_generation(HostId::from_uuid(host_id), effective_gen)
                    .await;
                if !acked {
                    return Err(map_err(
                        ErrorCode::EngramUnavailable,
                        "engram failed to acknowledge policy generation bump",
                    ));
                }
            }
            let _ = self
                .invites
                .lock()
                .await
                .mark_engram_acked(receipt.dedup_id);
        }
        if pending_bump || pending_ack {
            let _ = self
                .resync_tx
                .send((receipt.enrollment_id, ResyncReason::VisibilityRevoked));
        }
        // Snapshot invite status and policy_generation together under policy_reload_lock so
        // concurrent RevokeInvite can never yield Active grants at a revoked generation.
        let latest_rec = self.invites.lock().await.get(receipt.invite_id).cloned();
        let final_gen = self.policy.read().await.policy_generation;
        Ok((final_gen, latest_rec))
    }

    async fn lock_store_for_command(
        &self,
        id: RequestId,
        ctx: &ConnectionContext,
        host_id: Uuid,
        command_id: synapse::ids::CommandId,
    ) -> Result<
        (
            tokio::sync::MutexGuard<'_, crate::invites::InviteStore>,
            tokio::sync::RwLockWriteGuard<'_, EventStore>,
        ),
        ErrorFrame,
    > {
        let invites = self.invites.lock().await;
        if invites.has_command_key(ctx.principal_uuid, command_id)
            || invites.has_command_key(host_id, command_id)
        {
            return Err(ErrorFrame::request(
                id,
                ErrorCode::CommandIdTaken,
                "command_id already used by an invite command",
                false,
            ));
        }
        let store = self.store.write().await;
        Ok((invites, store))
    }

    #[allow(clippy::too_many_lines, clippy::missing_panics_doc)]
    pub async fn handle_request(
        self: &Arc<Self>,
        ctx: &ConnectionContext,
        id: RequestId,
        req: SomadRequest,
    ) -> Result<(SomadResponse, Vec<(ThreadId, TurnId, ItemId, Vec<String>)>), ErrorFrame> {
        self.handle_request_with_conn(ctx, id, req, 0).await
    }

    #[allow(clippy::too_many_lines, clippy::missing_panics_doc)]
    async fn handle_request_with_conn(
        self: &Arc<Self>,
        ctx: &ConnectionContext,
        id: RequestId,
        req: SomadRequest,
        conn_id: u64,
    ) -> Result<(SomadResponse, Vec<(ThreadId, TurnId, ItemId, Vec<String>)>), ErrorFrame> {
        Box::pin(self.handle_request_inner(ctx, id, req, conn_id)).await
    }

    #[allow(clippy::too_many_lines, clippy::missing_panics_doc)]
    async fn handle_request_inner(
        self: &Arc<Self>,
        ctx: &ConnectionContext,
        id: RequestId,
        req: SomadRequest,
        conn_id: u64,
    ) -> Result<(SomadResponse, Vec<(ThreadId, TurnId, ItemId, Vec<String>)>), ErrorFrame> {
        let map_err = |code: ErrorCode, msg: &str| ErrorFrame::request(id, code, msg, false);
        let policy = self.policy.read().await.clone();
        // Full canonical request digest prevents CommandId collisions across any altered field.
        let full_digest =
            sha256_hex(&serde_json::to_vec(&req).map_err(|_| {
                map_err(ErrorCode::Internal, "request digest serialization failed")
            })?);

        if crate::profiles_spaces::is_profiles_spaces_request(&req) {
            let (resp, _) = Box::pin(crate::profiles_spaces::handle_request(
                self,
                ctx,
                &req,
                full_digest,
            ))
            .await
            .map_err(|(code, msg)| map_err(code, &msg))?;
            return Ok((resp, Vec::new()));
        }

        if crate::group_room::is_group_room_request(&req) {
            let resp = Box::pin(crate::group_room::handle_request(
                self,
                ctx,
                &policy,
                req,
                full_digest,
                conn_id,
            ))
            .await
            .map_err(|(code, msg)| map_err(code, &msg))?;
            return Ok((resp, Vec::new()));
        }

        match &req {
            SomadRequest::GetRunTrace {
                profile_id,
                target_host_id,
                run_id,
                selection_generation,
                anchor_step_id,
                expected_through_run_seq,
                cursor,
            } => {
                let resp = crate::observability::service::handle_get_run_trace(
                    self,
                    ctx,
                    id,
                    *profile_id,
                    *target_host_id,
                    *run_id,
                    *selection_generation,
                    *anchor_step_id,
                    *expected_through_run_seq,
                    cursor.clone(),
                )
                .await
                .map_err(|e| map_err(e.code, &e.message))?;
                return Ok((resp, Vec::new()));
            }
            SomadRequest::GetRunStepPayload {
                profile_id,
                target_host_id,
                run_id,
                selection_generation,
                step_id,
                field,
                start_byte,
                expected_through_run_seq,
                cursor,
            } => {
                let resp = crate::observability::service::handle_get_run_step_payload(
                    self,
                    ctx,
                    id,
                    *profile_id,
                    *target_host_id,
                    *run_id,
                    *selection_generation,
                    *step_id,
                    *field,
                    *start_byte,
                    *expected_through_run_seq,
                    cursor.clone(),
                )
                .await
                .map_err(|e| map_err(e.code, &e.message))?;
                return Ok((resp, Vec::new()));
            }
            SomadRequest::SearchRunTrace {
                profile_id,
                target_host_id,
                run_id,
                selection_generation,
                query,
                kinds,
                statuses,
                expected_through_run_seq,
                cursor,
            } => {
                let resp = crate::observability::service::handle_search_run_trace(
                    self,
                    ctx,
                    id,
                    *profile_id,
                    *target_host_id,
                    *run_id,
                    *selection_generation,
                    query.clone(),
                    kinds.clone(),
                    statuses.clone(),
                    *expected_through_run_seq,
                    cursor.clone(),
                )
                .await
                .map_err(|e| map_err(e.code, &e.message))?;
                return Ok((resp, Vec::new()));
            }
            SomadRequest::ResolveRoutingReceiptTrace {
                profile_id,
                target_host_id,
                selection_generation,
                receipt_id,
                routing_revision,
            } => {
                let resp = crate::observability::service::handle_resolve_routing_receipt_trace(
                    self,
                    ctx,
                    *profile_id,
                    *target_host_id,
                    *selection_generation,
                    *receipt_id,
                    *routing_revision,
                )
                .await
                .map_err(|e| map_err(e.code, &e.message))?;
                return Ok((resp, Vec::new()));
            }
            _ => {}
        }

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
                let mut projects: Vec<ProjectRecord> = store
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
                drop(store);
                for p in &mut projects {
                    if p.tracker_binding.is_some() {
                        p.tracker_health = Some(self.tracker_coord.get_health(p.project_id).await);
                    }
                }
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
                let actor = Self::caller_auth_principal(&policy, ctx);
                if let Some(binding) = policy.project_trackers.get(&project_id) {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Read) {
                        return Err(map_err(ErrorCode::NotFound, "workflow not found"));
                    }
                }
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
                let actor = Self::caller_auth_principal(&policy, ctx);
                let store = self.store.read().await;
                let resolved_id = store.resolve_issue_id(issue_id);
                let issue = store
                    .state()
                    .issues
                    .get(&resolved_id)
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "cannot preview transition"))?;
                if let Some(binding) = policy.project_trackers.get(&issue.project_id) {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Read) {
                        return Err(map_err(ErrorCode::NotFound, "cannot preview transition"));
                    }
                }
                let preview = store
                    .preview_transition(resolved_id, &to_status)
                    .map_err(|c| map_err(c, "cannot preview transition"))?;
                Ok((SomadResponse::TransitionPreview { preview }, Vec::new()))
            }
            SomadRequest::GetIssue { issue_id } => {
                let actor = Self::caller_auth_principal(&policy, ctx);
                let store = self.store.read().await;
                let resolved_id = store.resolve_issue_id(issue_id);
                let issue = store
                    .state()
                    .issues
                    .get(&resolved_id)
                    .cloned()
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "issue not found"))?;
                if let Some(binding) = policy.project_trackers.get(&issue.project_id) {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Read) {
                        return Err(map_err(ErrorCode::NotFound, "issue not found"));
                    }
                }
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
                labels,
                human_assignees,
                bot_assignee,
            } => {
                if ctx.role == ConnectionRole::Observer {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "observers cannot create issues",
                    ));
                }
                if ctx.scoped_bot.is_some()
                    && self
                        .active_bot_turns
                        .lock()
                        .await
                        .get(&ctx.principal_uuid)
                        .is_none_or(Vec::is_empty)
                {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "scoped bot cannot mutate issues without an active turn",
                    ));
                }
                let actor = Self::caller_auth_principal(&policy, ctx);
                if let Some(binding) = policy.project_trackers.get(&project_id) {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Write) {
                        return Err(map_err(ErrorCode::NotFound, "project not found"));
                    }
                }
                let (inv_guard, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
                if let Some(intent) =
                    store.find_create_intent_by_command(ctx.principal_uuid, command_id)
                {
                    if intent.request_digest != full_digest {
                        return Err(map_err(
                            ErrorCode::CommandIdTaken,
                            "command_id already reserved by a different create intent",
                        ));
                    }
                    if matches!(
                        intent.state,
                        synapse::tracker::ExternalCreateIntentState::InFlight
                            | synapse::tracker::ExternalCreateIntentState::UnknownOutcome
                    ) {
                        return Err(map_err(
                            ErrorCode::Unavailable,
                            &format!(
                                "create intent {} is awaiting reconciliation ({:?})",
                                intent.intent_id, intent.state
                            ),
                        ));
                    }
                }
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let _cmd_res = store
                    .reserve_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?;
                if let Some(binding) = policy.project_trackers.get(&project_id).cloned()
                    && binding.tracker != "soma"
                {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Write) {
                        return Err(map_err(ErrorCode::NotFound, "project not found"));
                    }
                    let Some(provider) = self.tracker_coord.provider(&binding.tracker).await else {
                        return Err(map_err(
                            ErrorCode::Unavailable,
                            "external tracker provider is offline; refusing unconfirmed create",
                        ));
                    };
                    if provider.kind() != synapse::tracker::TrackerProviderKind::Soma {
                        let tracker_uuid = Self::canonical_tracker_uuid(&policy, &binding.tracker);
                        let correlation_marker = synapse::ids::derive_tracker_correlation_marker(
                            tracker_uuid,
                            project_id,
                            &ctx.principal_id,
                            command_id,
                        )
                        .to_string();
                        let intent_id = Uuid::now_v7();
                        let mut intent = crate::tracker_sync::ExternalCreateIntentRecord {
                            intent_id,
                            principal_uuid: ctx.principal_uuid,
                            principal_id: ctx.principal_id.clone(),
                            command_id,
                            request_digest: full_digest.clone(),
                            tracker_alias: binding.tracker.clone(),
                            project_id,
                            correlation_marker: correlation_marker.clone(),
                            draft: crate::tracker_sync::ExternalCreateIntentDraft {
                                title: title.clone(),
                                description: description.clone(),
                                priority,
                                parent_id,
                                stage,
                                labels: labels.clone(),
                                human_assignees: human_assignees.clone(),
                                bot_assignee,
                            },
                            state: synapse::tracker::ExternalCreateIntentState::InFlight,
                            created_at: crate::fs_util::now_timestamp(),
                            resolved_issue_id: None,
                            successor_intent_id: None,
                            diagnostic: None,
                        };
                        store
                            .upsert_create_intent(intent.clone())
                            .map_err(|c| map_err(c, "failed to persist create intent"))?;
                        drop(store);
                        drop(inv_guard);

                        let draft = synapse::tracker::NormalizedTaskDraft {
                            title: title.clone(),
                            body: Some(description.clone()),
                            status: synapse::tracker::NormalizedStatusTarget {
                                state: synapse::tracker::NormalizedTaskState::Open,
                                status_key: "todo".to_owned(),
                                state_reason: None,
                                remove_status_labels: Vec::new(),
                            },
                            labels: labels.clone(),
                            assignee_ids: Vec::new(),
                            priority: Some(Self::priority_to_wire(priority).to_owned()),
                        };
                        let obo = synapse::tracker::OboProvenance {
                            actor_principal_id: ctx.principal_uuid,
                            delegators: ctx.delegators.iter().map(|d| d.id).collect(),
                            on_behalf_of_external_user_id: None,
                            effective_perms: crate::tracker_sync::perms_to_wire(&eff),
                        };
                        match provider
                            .create_task(command_id.as_uuid(), &correlation_marker, &draft, &obo)
                            .await
                        {
                            Ok(receipt) => {
                                let mut store = self.store.write().await;
                                let (issue, _) = store
                                    .materialize_external_task_with_extras(
                                        tracker_uuid,
                                        &binding.tracker,
                                        provider.kind(),
                                        project_id,
                                        &receipt.task,
                                        synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
                                        Some((parent_id, stage, human_assignees, bot_assignee)),
                                        |iss| {
                                            intent.state = synapse::tracker::ExternalCreateIntentState::Committed;
                                            intent.resolved_issue_id = Some(iss.issue_id);
                                            vec![
                                                crate::store::StoredEvent::CreateIntentUpserted(
                                                    intent,
                                                ),
                                                crate::store::StoredEvent::CommandRecorded {
                                                    principal: ctx.principal_uuid,
                                                    command_id: command_id.as_uuid(),
                                                    request_digest: full_digest,
                                                    response: SomadResponse::Issue {
                                                        issue: iss.clone(),
                                                    },
                                                },
                                            ]
                                        },
                                    )
                                    .map_err(|c| {
                                        map_err(c, "failed to materialize created issue")
                                    })?;
                                for evt in store.drain_broadcasts() {
                                    let _ = self.events_tx.send(evt);
                                }
                                return Ok((SomadResponse::Issue { issue }, Vec::new()));
                            }
                            Err(e) => {
                                let diag = crate::harness::redact_secrets(&e.message);
                                intent.state = if e.outcome_unknown {
                                    synapse::tracker::ExternalCreateIntentState::UnknownOutcome
                                } else {
                                    synapse::tracker::ExternalCreateIntentState::Rejected
                                };
                                intent.diagnostic = Some(diag.clone());
                                let mut store = self.store.write().await;
                                let _ = store.upsert_create_intent(intent);
                                return Err(map_err(e.code, &diag));
                            }
                        }
                    }
                }
                let (issue, _) = store
                    .create_issue_with_command_and_fields(
                        project_id,
                        title,
                        description,
                        priority,
                        parent_id,
                        stage,
                        labels,
                        human_assignees,
                        bot_assignee,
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
            SomadRequest::UpdateIssue {
                command_id,
                issue_id,
                base_revision,
                title,
                description,
                priority,
                add_labels,
                remove_labels,
                human_assignees,
                bot_assignee,
                clear_bot_assignee,
                parent_id,
                blocked_by,
            } => {
                if ctx.role == ConnectionRole::Observer {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "observers cannot update issues",
                    ));
                }
                if ctx.scoped_bot.is_some()
                    && self
                        .active_bot_turns
                        .lock()
                        .await
                        .get(&ctx.principal_uuid)
                        .is_none_or(Vec::is_empty)
                {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "scoped bot cannot mutate issues without an active turn",
                    ));
                }
                let actor = Self::caller_auth_principal(&policy, ctx);
                let resolved_pre = {
                    let s = self.store.read().await;
                    s.resolve_issue_id(issue_id)
                };
                let mut_lock = self.tracker_coord.mutation_lock(resolved_pre).await;
                let _mut_guard = mut_lock.lock().await;
                let (inv_guard, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let _cmd_res = store
                    .reserve_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?;
                let resolved_id = store.resolve_issue_id(issue_id);
                let mut issue = store
                    .state()
                    .issues
                    .get(&resolved_id)
                    .cloned()
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "issue not found"))?;
                if issue.revision != base_revision {
                    return Err(map_err(
                        ErrorCode::RevisionConflict,
                        "issue revision conflict",
                    ));
                }
                if let Some(binding) = policy.project_trackers.get(&issue.project_id) {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Write) {
                        return Err(map_err(ErrorCode::NotFound, "issue not found"));
                    }
                    if let Some(provider) = self.tracker_coord.provider(&binding.tracker).await
                        && provider.kind() != synapse::tracker::TrackerProviderKind::Soma
                        && let Some(ext_ref) = &issue.external_ref
                    {
                        let patch = synapse::tracker::NormalizedTaskPatch {
                            title: title.clone(),
                            body: description.clone(),
                            add_labels: add_labels.clone(),
                            remove_labels: remove_labels.clone(),
                            assignee_ids: None,
                            priority: priority.map(|p| Self::priority_to_wire(p).to_owned()),
                        };
                        let obo = synapse::tracker::OboProvenance {
                            actor_principal_id: ctx.principal_uuid,
                            delegators: ctx.delegators.iter().map(|d| d.id).collect(),
                            on_behalf_of_external_user_id: None,
                            effective_perms: crate::tracker_sync::perms_to_wire(&eff),
                        };
                        let expected_ver = store
                            .state()
                            .issue_upstream_versions
                            .get(&resolved_id)
                            .cloned();
                        let ext_id = ext_ref.external_id.clone();
                        let tracker_uuid = Self::canonical_tracker_uuid(&policy, &binding.tracker);
                        let tracker_alias = binding.tracker.clone();
                        let provider_kind = provider.kind();
                        let issue_project_id = issue.project_id;
                        drop(store);
                        drop(inv_guard);
                        if let Some(expected) = expected_ver.as_deref() {
                            let fetch = provider.get_task(&ext_id, None).await.map_err(|e| {
                                map_err(e.code, &crate::harness::redact_secrets(&e.message))
                            })?;
                            if !fetch.not_modified {
                                let Some(remote) = fetch.task else {
                                    return Err(map_err(
                                        ErrorCode::NotFound,
                                        "upstream issue no longer exists",
                                    ));
                                };
                                if remote.upstream_version != expected {
                                    let integrity = crate::tracker_sync::classify_task_changes(
                                        &policy,
                                        &tracker_alias,
                                        &remote,
                                    );
                                    let mut s = self.store.write().await;
                                    let _ = s.materialize_external_task_checked(
                                        tracker_uuid,
                                        &tracker_alias,
                                        provider_kind,
                                        issue_project_id,
                                        &remote,
                                        integrity,
                                        None,
                                    );
                                    for evt in s.drain_broadcasts() {
                                        let _ = self.events_tx.send(evt);
                                    }
                                    return Err(map_err(
                                        ErrorCode::RevisionConflict,
                                        "upstream issue changed; projection refreshed",
                                    ));
                                }
                            }
                        }
                        let receipt = provider
                            .update_task(
                                command_id.as_uuid(),
                                &ext_id,
                                expected_ver.as_deref(),
                                &patch,
                                &obo,
                            )
                            .await
                            .map_err(|e| {
                                map_err(e.code, &crate::harness::redact_secrets(&e.message))
                            })?;
                        store = self.store.write().await;
                        let _ =
                            store.append(crate::store::StoredEvent::IssueUpstreamVersionRecorded {
                                issue_id: resolved_id,
                                upstream_version: receipt.upstream_version,
                            });
                        issue.sync_state = synapse::tracker::IssueSyncState::Synced;
                    }
                }
                if let Some(t) = title {
                    issue.title = t;
                }
                if let Some(d) = description {
                    issue.description = d;
                }
                if let Some(p) = priority {
                    issue.priority = p;
                }
                for rem in &remove_labels {
                    issue.labels.retain(|l| l != rem);
                }
                for add in add_labels {
                    if !issue.labels.contains(&add) {
                        issue.labels.push(add);
                    }
                }
                if let Some(ha) = human_assignees {
                    issue.human_assignees = ha;
                }
                if clear_bot_assignee {
                    issue.bot_assignee = None;
                } else if let Some(ba) = bot_assignee {
                    issue.bot_assignee = Some(ba);
                }
                if let Some(pid) = parent_id {
                    issue.parent_id = Some(pid);
                }
                if let Some(bb) = blocked_by {
                    issue.blocked_by = bb;
                }
                issue.revision = issue.revision.saturating_add(1);
                issue.updated_at = crate::fs_util::now_timestamp();
                let resp = SomadResponse::Issue {
                    issue: issue.clone(),
                };
                let seq = store
                    .append(crate::store::StoredEvent::Batch(vec![
                        crate::store::StoredEvent::IssueUpdated(issue.clone()),
                        crate::store::StoredEvent::CommandRecorded {
                            principal: ctx.principal_uuid,
                            command_id: command_id.as_uuid(),
                            request_digest: full_digest,
                            response: resp.clone(),
                        },
                    ]))
                    .map_err(|_| map_err(ErrorCode::Internal, "failed to persist issue update"))?;
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: seq,
                    target_hint: crate::store::EventTargetHint::Issue {
                        project_id: issue.project_id,
                        issue_id: issue.issue_id,
                    },
                    event: synapse::somad::SomadEvent::IssueUpdated { issue },
                    peer_tainted: false,
                    inbox_principal: None,
                });
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                Ok((resp, Vec::new()))
            }
            SomadRequest::TransitionIssue {
                command_id,
                issue_id,
                base_revision,
                to_status,
            } => {
                struct ExtTransition {
                    provider: soma_trackers::SharedTrackerProvider,
                    tracker_uuid: Uuid,
                    tracker_alias: String,
                    issue_project_id: synapse::ids::ProjectId,
                    ext_id: String,
                    expected_ver: String,
                    target: synapse::tracker::NormalizedStatusTarget,
                    obo: synapse::tracker::OboProvenance,
                }
                if ctx.role == ConnectionRole::Observer {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "observers cannot transition issues",
                    ));
                }
                if ctx.scoped_bot.is_some()
                    && self
                        .active_bot_turns
                        .lock()
                        .await
                        .get(&ctx.principal_uuid)
                        .is_none_or(Vec::is_empty)
                {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "scoped bot cannot mutate issues without an active turn",
                    ));
                }
                let actor = Self::caller_auth_principal(&policy, ctx);
                let resolved_pre = {
                    let s = self.store.read().await;
                    s.resolve_issue_id(issue_id)
                };
                let mut_lock = self.tracker_coord.mutation_lock(resolved_pre).await;
                let _mut_guard = mut_lock.lock().await;
                let (inv_guard, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let _cmd_res = store
                    .reserve_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?;
                let resolved_id = store.resolve_issue_id(issue_id);
                let mut ext_transition: Option<ExtTransition> = None;
                if let Some(existing) = store.state().issues.get(&resolved_id)
                    && let Some(binding) = policy.project_trackers.get(&existing.project_id)
                {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Write) {
                        return Err(map_err(ErrorCode::NotFound, "issue not found"));
                    }
                    let Some(provider) = self.tracker_coord.provider(&binding.tracker).await else {
                        return Err(map_err(
                            ErrorCode::Unavailable,
                            "external tracker provider is offline; refusing unconfirmed transition",
                        ));
                    };
                    if provider.kind() != synapse::tracker::TrackerProviderKind::Soma
                        && let Some(ext_ref) = &existing.external_ref
                    {
                        // Pre-flight revision & workflow validation BEFORE mutating upstream (Vex #2).
                        if existing.revision != base_revision {
                            return Err(map_err(
                                ErrorCode::RevisionConflict,
                                "issue revision conflict",
                            ));
                        }
                        store
                            .preview_transition(resolved_id, &to_status)
                            .map_err(|c| map_err(c, "cannot transition issue"))?;
                        let expected_version = store
                            .state()
                            .issue_upstream_versions
                            .get(&resolved_id)
                            .cloned();
                        let state = if matches!(to_status.as_str(), "done" | "cancelled") {
                            synapse::tracker::NormalizedTaskState::Closed
                        } else {
                            synapse::tracker::NormalizedTaskState::Open
                        };
                        let state_reason = match to_status.as_str() {
                            "done" => Some(synapse::tracker::StateReason::Completed),
                            "cancelled" => Some(synapse::tracker::StateReason::NotPlanned),
                            _ => None,
                        };
                        let remove_status_labels: Vec<String> = existing
                            .labels
                            .iter()
                            .filter(|l| l.starts_with("status:") || l.starts_with("status::"))
                            .cloned()
                            .collect();
                        let target = synapse::tracker::NormalizedStatusTarget {
                            state,
                            status_key: to_status.clone(),
                            state_reason,
                            remove_status_labels,
                        };
                        let obo = synapse::tracker::OboProvenance {
                            actor_principal_id: ctx.principal_uuid,
                            delegators: ctx.delegators.iter().map(|d| d.id).collect(),
                            on_behalf_of_external_user_id: None,
                            effective_perms: crate::tracker_sync::perms_to_wire(&eff),
                        };
                        ext_transition = Some(ExtTransition {
                            provider,
                            tracker_uuid: Self::canonical_tracker_uuid(&policy, &binding.tracker),
                            tracker_alias: binding.tracker.clone(),
                            issue_project_id: existing.project_id,
                            ext_id: ext_ref.external_id.clone(),
                            expected_ver: expected_version.unwrap_or_default(),
                            target,
                            obo,
                        });
                    }
                }
                if let Some(ExtTransition {
                    provider,
                    tracker_uuid,
                    tracker_alias,
                    issue_project_id,
                    ext_id,
                    expected_ver,
                    target,
                    obo,
                }) = ext_transition
                {
                    drop(store);
                    drop(inv_guard);
                    let exp_opt = (!expected_ver.is_empty()).then_some(expected_ver.as_str());
                    if let Some(expected) = exp_opt {
                        let fetch = provider.get_task(&ext_id, None).await.map_err(|e| {
                            map_err(e.code, &crate::harness::redact_secrets(&e.message))
                        })?;
                        if !fetch.not_modified {
                            let Some(remote) = fetch.task else {
                                return Err(map_err(
                                    ErrorCode::NotFound,
                                    "upstream issue no longer exists",
                                ));
                            };
                            if remote.upstream_version != expected {
                                let integrity = crate::tracker_sync::classify_task_changes(
                                    &policy,
                                    &tracker_alias,
                                    &remote,
                                );
                                let mut s = self.store.write().await;
                                let _ = s.materialize_external_task_checked(
                                    tracker_uuid,
                                    &tracker_alias,
                                    provider.kind(),
                                    issue_project_id,
                                    &remote,
                                    integrity,
                                    None,
                                );
                                for evt in s.drain_broadcasts() {
                                    let _ = self.events_tx.send(evt);
                                }
                                return Err(map_err(
                                    ErrorCode::RevisionConflict,
                                    "upstream issue changed; projection refreshed",
                                ));
                            }
                        }
                    }
                    let receipt = provider
                        .transition_task(command_id.as_uuid(), &ext_id, exp_opt, &target, &obo)
                        .await
                        .map_err(|e| {
                            map_err(e.code, &crate::harness::redact_secrets(&e.message))
                        })?;
                    store = self.store.write().await;
                    let _ = store.append(crate::store::StoredEvent::IssueUpstreamVersionRecorded {
                        issue_id: resolved_id,
                        upstream_version: receipt.upstream_version,
                    });
                }
                let (issue, auto_run, _) = store
                    .transition_issue_with_command_and_host(
                        resolved_id,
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
                    let cancel = CancellationToken::new();
                    self.active_runs
                        .lock()
                        .await
                        .insert(run.run_id, cancel.clone());
                    let node = Arc::clone(self);
                    let run_id = run.run_id;
                    let bot_id = run.bot_id;
                    let caller_uuid = ctx.principal_uuid;
                    tokio::spawn(async move {
                        let _ = node
                            .execute_and_finish_run_inner(
                                run_id,
                                issue_id,
                                bot_id,
                                caller_uuid,
                                None,
                                false,
                                None,
                                cancel,
                            )
                            .await;
                    });
                }
                Ok((resp, Vec::new()))
            }
            SomadRequest::AddComment {
                command_id,
                issue_id,
                parent_comment_id,
                body,
                actions,
                visibility,
            } => {
                if ctx.role == ConnectionRole::Observer {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "observers cannot add comments",
                    ));
                }
                if ctx.scoped_bot.is_some()
                    && self
                        .active_bot_turns
                        .lock()
                        .await
                        .get(&ctx.principal_uuid)
                        .is_none_or(Vec::is_empty)
                {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "scoped bot cannot comment without an active turn",
                    ));
                }
                let actor = Self::caller_auth_principal(&policy, ctx);
                let resolved_pre = {
                    let s = self.store.read().await;
                    s.resolve_issue_id(issue_id)
                };
                let mut_lock = self.tracker_coord.mutation_lock(resolved_pre).await;
                let _mut_guard = mut_lock.lock().await;
                let (inv_guard, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let _cmd_res = store
                    .reserve_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?;
                let resolved_id = store.resolve_issue_id(issue_id);
                let (parent_ext_id, parent_is_pending_push) = parent_comment_id
                    .and_then(|pid| {
                        store.state().comments.get(&resolved_id).and_then(|cs| {
                            cs.iter().find(|c| c.comment_id == pid).map(|c| {
                                (
                                    c.external_comment_id.clone(),
                                    c.sync_state == synapse::tracker::IssueSyncState::PendingPush,
                                )
                            })
                        })
                    })
                    .unwrap_or((None, false));
                let mut ext_comment_id: Option<String> = None;
                let mut ext_comment_sync = synapse::tracker::IssueSyncState::Native;
                let mut pending_thread_record: Option<(String, String, String)> = None;
                let mut mark_initial_flush_in_flight = false;
                let mut recorded_command_attempt = false;
                if let Some(issue) = store.state().issues.get(&resolved_id)
                    && let Some(binding) = policy.project_trackers.get(&issue.project_id)
                {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Comment)
                        && !eff.contains(&crate::config::TrackerPerm::Write)
                    {
                        return Err(map_err(ErrorCode::NotFound, "issue not found"));
                    }
                    if visibility == synapse::tracker::CommentVisibility::Internal
                        && let Some(tc) = policy.trackers.get(&binding.tracker)
                        && tc.kind == synapse::tracker::TrackerProviderKind::Github
                    {
                        return Err(map_err(
                            ErrorCode::UnsupportedCapability,
                            "GitHub Issues does not support private/internal notes",
                        ));
                    }
                    if let Some(provider) = self.tracker_coord.provider(&binding.tracker).await
                        && provider.kind() != synapse::tracker::TrackerProviderKind::Soma
                        && let Some(ext_ref) = &issue.external_ref
                    {
                        let ext_id = ext_ref.external_id.clone();
                        let tracker_alias = binding.tracker.clone();
                        let is_outbox =
                            binding.write_mode == synapse::tracker::WriteMode::OfflineOutbox;
                        if parent_is_pending_push && parent_ext_id.is_none() {
                            if is_outbox {
                                ext_comment_sync = synapse::tracker::IssueSyncState::PendingPush;
                            } else {
                                return Err(map_err(
                                    ErrorCode::Unavailable,
                                    "parent comment has not synced upstream yet",
                                ));
                            }
                        } else {
                            let obo = synapse::tracker::OboProvenance {
                                actor_principal_id: ctx.principal_uuid,
                                delegators: ctx.delegators.iter().map(|d| d.id).collect(),
                                on_behalf_of_external_user_id: None,
                                effective_perms: crate::tracker_sync::perms_to_wire(&eff),
                            };
                            store
                                .append(crate::store::StoredEvent::CommentCommandAttempted {
                                    principal: ctx.principal_uuid,
                                    command_id: command_id.as_uuid(),
                                    in_flight: true,
                                    request_digest: Some(full_digest.clone()),
                                })
                                .map_err(|_| {
                                    map_err(
                                        ErrorCode::Internal,
                                        "failed to persist comment delivery attempt",
                                    )
                                })?;
                            recorded_command_attempt = true;
                            drop(store);
                            drop(inv_guard);
                            match provider
                                .add_comment(
                                    command_id.as_uuid(),
                                    &ext_id,
                                    parent_ext_id.as_deref(),
                                    &body,
                                    visibility,
                                    &obo,
                                )
                                .await
                            {
                                Ok(receipt) => {
                                    if let Some(tid) = receipt.comment.thread_id {
                                        pending_thread_record = Some((
                                            tracker_alias,
                                            receipt.comment.external_comment_id.clone(),
                                            tid,
                                        ));
                                    }
                                    ext_comment_id = Some(receipt.comment.external_comment_id);
                                    ext_comment_sync = synapse::tracker::IssueSyncState::Synced;
                                }
                                Err(e) if is_outbox && e.outcome_unknown => {
                                    ext_comment_sync =
                                        synapse::tracker::IssueSyncState::PendingPush;
                                    mark_initial_flush_in_flight = true;
                                }
                                Err(e) if is_outbox && e.code == ErrorCode::Unavailable => {
                                    ext_comment_sync =
                                        synapse::tracker::IssueSyncState::PendingPush;
                                }
                                Err(e) => {
                                    if !e.outcome_unknown {
                                        let mut s = self.store.write().await;
                                        let _ = s.append(
                                            crate::store::StoredEvent::CommentCommandAttempted {
                                                principal: ctx.principal_uuid,
                                                command_id: command_id.as_uuid(),
                                                in_flight: false,
                                                request_digest: None,
                                            },
                                        );
                                    }
                                    return Err(map_err(
                                        e.code,
                                        &crate::harness::redact_secrets(&e.message),
                                    ));
                                }
                            }
                            store = self.store.write().await;
                        }
                    } else if binding.write_mode == synapse::tracker::WriteMode::OfflineOutbox
                        && issue.external_ref.is_some()
                    {
                        ext_comment_sync = synapse::tracker::IssueSyncState::PendingPush;
                    }
                }
                let humans_by_slug: BTreeMap<String, Uuid> = policy
                    .humans_by_id
                    .iter()
                    .map(|(uid, slug)| (slug.clone(), *uid))
                    .collect();
                let origin = if let Some(ref bot_slug) = ctx.scoped_bot {
                    EventStore::local_bot_origin(
                        &policy.daemon_name,
                        bot_slug.as_str(),
                        ctx.principal_uuid,
                    )
                } else {
                    EventStore::local_human_origin(
                        &policy.daemon_name,
                        &ctx.principal_id,
                        ctx.principal_uuid,
                    )
                };
                let (comment, _) = store
                    .add_comment_with_command_and_extras(
                        resolved_id,
                        parent_comment_id,
                        origin,
                        &body,
                        actions,
                        visibility,
                        ext_comment_id,
                        ext_comment_sync,
                        &humans_by_slug,
                        Some((ctx.principal_uuid, command_id, full_digest)),
                        |comment_id| {
                            let mut extras = Vec::new();
                            if recorded_command_attempt {
                                extras.push(crate::store::StoredEvent::CommentCommandAttempted {
                                    principal: ctx.principal_uuid,
                                    command_id: command_id.as_uuid(),
                                    in_flight: false,
                                    request_digest: None,
                                });
                            }
                            if mark_initial_flush_in_flight {
                                extras.push(crate::store::StoredEvent::CommentFlushAttempted {
                                    comment_id,
                                    in_flight: true,
                                });
                            }
                            if let Some((tracker_alias, external_comment_id, thread_id)) =
                                pending_thread_record.take()
                            {
                                extras.push(
                                    crate::store::StoredEvent::ExternalCommentThreadRecorded {
                                        tracker_alias,
                                        external_comment_id,
                                        thread_id,
                                    },
                                );
                            }
                            extras
                        },
                    )
                    .map_err(|c| map_err(c, "add comment failed"))?;
                if ext_comment_sync == synapse::tracker::IssueSyncState::PendingPush
                    && let Some(iss) = store.state().issues.get(&resolved_id)
                {
                    let proj_id = iss.project_id;
                    let mut cnt = 0u32;
                    for pi in store.state().issues.values() {
                        if pi.project_id == proj_id
                            && let Some(comments) = store.state().comments.get(&pi.issue_id)
                        {
                            cnt = cnt.saturating_add(
                                u32::try_from(
                                    comments
                                        .iter()
                                        .filter(|c| {
                                            c.sync_state
                                                == synapse::tracker::IssueSyncState::PendingPush
                                        })
                                        .count(),
                                )
                                .unwrap_or(u32::MAX),
                            );
                        }
                    }
                    self.tracker_coord
                        .set_pending_outbox_count(proj_id, cnt)
                        .await;
                }
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                let resp = SomadResponse::Comment { comment };
                Ok((resp, Vec::new()))
            }
            SomadRequest::SyncProject {
                command_id,
                project_id,
            } => {
                let actor = Self::caller_auth_principal(&policy, ctx);
                if let Some(binding) = policy.project_trackers.get(&project_id) {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Read) {
                        return Err(map_err(ErrorCode::NotFound, "project not found"));
                    }
                    let _cmd_res = {
                        let s = self.store.read().await;
                        if let Some(cached) = s
                            .check_command(ctx.principal_uuid, command_id, &full_digest)
                            .map_err(|c| map_err(c, "command id check failed"))?
                        {
                            return Ok((cached, Vec::new()));
                        }
                        s.reserve_command(ctx.principal_uuid, command_id, &full_digest)
                            .map_err(|c| map_err(c, "command id check failed"))?
                    };
                    if let Some(rl) = self.tracker_coord.active_rate_limit(project_id).await {
                        return Ok((
                            SomadResponse::ProjectSynced {
                                project_id,
                                applied_events: 0,
                                tracker_health: rl,
                            },
                            Vec::new(),
                        ));
                    }
                    let Some(provider) = self.tracker_coord.provider(&binding.tracker).await else {
                        return Err(map_err(
                            ErrorCode::Unavailable,
                            "external tracker provider is not connected",
                        ));
                    };
                    let sync_lock = self.tracker_coord.sync_lock(project_id).await;
                    let (_sync_guard, coalesced) = match sync_lock.try_lock() {
                        Ok(g) => (g, false),
                        Err(_) => (sync_lock.lock().await, true),
                    };
                    {
                        let s = self.store.read().await;
                        if let Some(cached) = s
                            .check_persisted_command(ctx.principal_uuid, command_id, &full_digest)
                            .map_err(|c| map_err(c, "command id check failed"))?
                        {
                            return Ok((cached, Vec::new()));
                        }
                    }
                    if coalesced {
                        return match self.tracker_coord.last_sync_outcome(project_id).await {
                            Some(Err((code, msg))) => Err(map_err(code, &msg)),
                            Some(Ok(health)) => {
                                let resp = SomadResponse::ProjectSynced {
                                    project_id,
                                    applied_events: 0,
                                    tracker_health: health,
                                };
                                let mut store = self.store.write().await;
                                store
                                    .append(crate::store::StoredEvent::CommandRecorded {
                                        principal: ctx.principal_uuid,
                                        command_id: command_id.as_uuid(),
                                        request_digest: full_digest,
                                        response: resp.clone(),
                                    })
                                    .map_err(|_| {
                                        map_err(
                                            ErrorCode::Internal,
                                            "failed to persist sync command receipt",
                                        )
                                    })?;
                                Ok((resp, Vec::new()))
                            }
                            None => Err(map_err(
                                ErrorCode::Unavailable,
                                "coalesced sync finished without a recorded outcome",
                            )),
                        };
                    }
                    if let Some(rl) = self.tracker_coord.active_rate_limit(project_id).await {
                        return Ok((
                            SomadResponse::ProjectSynced {
                                project_id,
                                applied_events: 0,
                                tracker_health: rl,
                            },
                            Vec::new(),
                        ));
                    }
                    let mut applied_events = 0u64;
                    let binding_scope = format!(
                        "{}:{}",
                        binding.tracker,
                        policy
                            .trackers
                            .get(&binding.tracker)
                            .and_then(|tc| tc
                                .project_path
                                .as_deref()
                                .or(tc.repo.as_deref())
                                .or(tc.project_identifier.as_deref()))
                            .unwrap_or("default")
                    );
                    let mut checkpoint = crate::tracker_sync::TrackerCacheCheckpoint::load_scoped(
                        &self.state_dir,
                        project_id,
                        &binding_scope,
                    );
                    let mut cursor = checkpoint.cursor.clone();
                    let mut etag = checkpoint.etag.clone();
                    let tracker_uuid = Self::canonical_tracker_uuid(&policy, &binding.tracker);
                    let provider_kind = provider.kind();
                    let mut all_pulled_tasks: Vec<(
                        synapse::tracker::NormalizedTask,
                        synapse::somad::IssueRecord,
                    )> = Vec::new();
                    let mut all_pulled_relations: Vec<synapse::tracker::NormalizedRelation> =
                        Vec::new();
                    let mut flush_error: Option<(ErrorCode, String)> = None;
                    // Flush any durable `PendingPush` comments queued under `OfflineOutbox` mode.
                    {
                        let pending_comments: Vec<(
                            synapse::ids::IssueId,
                            String,
                            synapse::somad::IssueComment,
                        )> = {
                            let s = self.store.read().await;
                            let mut out = Vec::new();
                            for iss in s.state().issues.values() {
                                if iss.project_id == project_id
                                    && let Some(ext_ref) = &iss.external_ref
                                    && ext_ref.tracker_alias == binding.tracker
                                    && let Some(comments) = s.state().comments.get(&iss.issue_id)
                                {
                                    for c in comments {
                                        if c.sync_state
                                            == synapse::tracker::IssueSyncState::PendingPush
                                            && !s
                                                .state()
                                                .in_flight_comment_flushes
                                                .contains(&c.comment_id)
                                        {
                                            out.push((
                                                iss.issue_id,
                                                ext_ref.external_id.clone(),
                                                c.clone(),
                                            ));
                                        }
                                    }
                                }
                            }
                            out
                        };
                        let obo = synapse::tracker::OboProvenance {
                            actor_principal_id: ctx.principal_uuid,
                            delegators: ctx.delegators.iter().map(|d| d.id).collect(),
                            on_behalf_of_external_user_id: None,
                            effective_perms: crate::tracker_sync::perms_to_wire(&eff),
                        };
                        for (iss_id, ext_id, mut cmt) in pending_comments {
                            let parent_ext = {
                                let s = self.store.read().await;
                                cmt.parent_comment_id.and_then(|pid| {
                                    s.state().comments.get(&iss_id).and_then(|comments| {
                                        comments
                                            .iter()
                                            .find(|p| p.comment_id == pid)
                                            .and_then(|p| p.external_comment_id.clone())
                                    })
                                })
                            };
                            if cmt.parent_comment_id.is_some() && parent_ext.is_none() {
                                // Keep dependent replies queued until the parent's upstream ID/thread is known.
                                continue;
                            }
                            // Persist a durable in-flight delivery attempt BEFORE calling POST so
                            // uncertain outcomes (lost ack / post-POST WAL failure) never repost.
                            {
                                let mut s = self.store.write().await;
                                if s.append(crate::store::StoredEvent::CommentFlushAttempted {
                                    comment_id: cmt.comment_id,
                                    in_flight: true,
                                })
                                .is_err()
                                {
                                    let msg = "failed to persist pre-flight flush attempt to WAL"
                                        .to_owned();
                                    drop(s);
                                    self.tracker_coord
                                        .record_sync_outcome(
                                            project_id,
                                            Err((ErrorCode::Internal, msg.clone())),
                                        )
                                        .await;
                                    return Err(map_err(ErrorCode::Internal, &msg));
                                }
                            }
                            match provider
                                .add_comment(
                                    cmt.comment_id.as_uuid(),
                                    &ext_id,
                                    parent_ext.as_deref(),
                                    &cmt.body,
                                    cmt.visibility,
                                    &obo,
                                )
                                .await
                            {
                                Ok(receipt) => {
                                    cmt.external_comment_id =
                                        Some(receipt.comment.external_comment_id.clone());
                                    cmt.sync_state = synapse::tracker::IssueSyncState::Synced;
                                    let mut s = self.store.write().await;
                                    let mut batch = vec![
                                        crate::store::StoredEvent::CommentFlushAttempted {
                                            comment_id: cmt.comment_id,
                                            in_flight: false,
                                        },
                                        crate::store::StoredEvent::CommentAdded(cmt.clone()),
                                    ];
                                    if let Some(tid) = receipt.comment.thread_id {
                                        batch.push(
                                            crate::store::StoredEvent::ExternalCommentThreadRecorded {
                                                tracker_alias: binding.tracker.clone(),
                                                external_comment_id: receipt
                                                    .comment
                                                    .external_comment_id,
                                                thread_id: tid,
                                            },
                                        );
                                    }
                                    let Ok(seq) = s.append(crate::store::StoredEvent::Batch(batch))
                                    else {
                                        let msg =
                                            "failed to persist flushed comment to WAL".to_owned();
                                        drop(s);
                                        self.tracker_coord
                                            .record_sync_outcome(
                                                project_id,
                                                Err((ErrorCode::Internal, msg.clone())),
                                            )
                                            .await;
                                        return Err(map_err(ErrorCode::Internal, &msg));
                                    };
                                    s.record_broadcast(crate::store::BroadcastEvent {
                                        sequence: seq,
                                        target_hint: crate::store::EventTargetHint::Issue {
                                            project_id,
                                            issue_id: iss_id,
                                        },
                                        event: synapse::somad::SomadEvent::CommentAdded {
                                            comment: cmt,
                                        },
                                        peer_tainted: false,
                                        inbox_principal: None,
                                    });
                                    for evt in s.drain_broadcasts() {
                                        let _ = self.events_tx.send(evt);
                                    }
                                    applied_events += 1;
                                }
                                Err(e) => {
                                    if !e.outcome_unknown {
                                        let mut s = self.store.write().await;
                                        let _ = s.append(
                                            crate::store::StoredEvent::CommentFlushAttempted {
                                                comment_id: cmt.comment_id,
                                                in_flight: false,
                                            },
                                        );
                                    }
                                    let redacted = crate::harness::redact_secrets(&e.message);
                                    flush_error = Some((e.code, redacted));
                                    break;
                                }
                            }
                        }
                    }
                    let mut scan_complete = false;
                    for _page_idx in 0..20 {
                        match provider
                            .pull_delta(cursor.as_deref(), etag.as_deref(), 50)
                            .await
                        {
                            Ok(page) => {
                                if page.not_modified {
                                    scan_complete = true;
                                    break;
                                }
                                let mut store = self.store.write().await;
                                for task in &page.tasks {
                                    let integrity = crate::tracker_sync::classify_task_changes(
                                        &policy,
                                        &binding.tracker,
                                        task,
                                    );
                                    let (issue, changed) = match store
                                        .materialize_external_task_checked(
                                            tracker_uuid,
                                            &binding.tracker,
                                            provider_kind,
                                            project_id,
                                            task,
                                            integrity,
                                            None,
                                        ) {
                                        Ok(pair) => pair,
                                        Err(code) => {
                                            let msg =
                                                "failed to persist synced issue to WAL".to_owned();
                                            drop(store);
                                            self.tracker_coord
                                                .record_sync_outcome(
                                                    project_id,
                                                    Err((code.clone(), msg.clone())),
                                                )
                                                .await;
                                            return Err(map_err(code, &msg));
                                        }
                                    };
                                    if changed {
                                        applied_events += 1;
                                    }
                                    all_pulled_tasks.push((task.clone(), issue));
                                }
                                for nc in &page.comments {
                                    if let Some(target_issue_id) = store.lookup_external_issue_id(
                                        tracker_uuid,
                                        &nc.task_external_id,
                                    ) {
                                        let parent_local = nc
                                            .parent_external_comment_id
                                            .as_deref()
                                            .and_then(|pid| {
                                                store
                                                    .state()
                                                    .comments
                                                    .get(&target_issue_id)
                                                    .and_then(|list| {
                                                        list.iter()
                                                            .find(|c| {
                                                                c.external_comment_id.as_deref()
                                                                    == Some(pid)
                                                            })
                                                            .map(|c| c.comment_id)
                                                    })
                                            });
                                        let existing_opt = store
                                            .state()
                                            .comments
                                            .get(&target_issue_id)
                                            .and_then(|list| {
                                                list.iter()
                                                    .find(|c| {
                                                        c.external_comment_id.as_deref()
                                                            == Some(nc.external_comment_id.as_str())
                                                    })
                                                    .cloned()
                                            });
                                        let mapped_human = policy.external_identities.get(&(
                                            binding.tracker.clone(),
                                            nc.author.external_user_id.clone(),
                                        ));
                                        let (origin, integrity) = match mapped_human {
                                            Some(p)
                                                if p.kind
                                                    == crate::config::PrincipalKind::Human =>
                                            {
                                                let slug = policy.humans_by_id.get(&p.id).map_or(
                                                    nc.author.username.as_str(),
                                                    String::as_str,
                                                );
                                                (
                                                    EventStore::local_human_origin(
                                                        &policy.daemon_name,
                                                        slug,
                                                        p.id,
                                                    ),
                                                    synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
                                                )
                                            }
                                            _ => {
                                                let ext_uid = Uuid::new_v5(
                                                    &tracker_uuid,
                                                    nc.author.external_user_id.as_bytes(),
                                                );
                                                (
                                                    EventStore::local_human_origin(
                                                        &policy.daemon_name,
                                                        &nc.author.username,
                                                        ext_uid,
                                                    ),
                                                    synapse::engram::authz::IntegrityTier::T4UntrustedExternal,
                                                )
                                            }
                                        };
                                        let created_at =
                                            synapse::ids::Timestamp::parse(&nc.created_at)
                                                .unwrap_or_else(|_| {
                                                    crate::fs_util::now_timestamp()
                                                });
                                        if let Some(mut existing) = existing_opt {
                                            if existing.body != nc.body
                                                || existing.visibility != nc.visibility
                                                || existing.parent_comment_id != parent_local
                                            {
                                                existing.body.clone_from(&nc.body);
                                                existing.visibility = nc.visibility;
                                                existing.parent_comment_id = parent_local;
                                                let Ok(seq) = store.append(
                                                    crate::store::StoredEvent::CommentAdded(
                                                        existing.clone(),
                                                    ),
                                                ) else {
                                                    let msg =
                                                        "failed to update synced comment in WAL"
                                                            .to_owned();
                                                    drop(store);
                                                    self.tracker_coord
                                                        .record_sync_outcome(
                                                            project_id,
                                                            Err((ErrorCode::Internal, msg.clone())),
                                                        )
                                                        .await;
                                                    return Err(map_err(ErrorCode::Internal, &msg));
                                                };
                                                store
                                                    .record_broadcast(crate::store::BroadcastEvent {
                                                    sequence: seq,
                                                    target_hint:
                                                        crate::store::EventTargetHint::Issue {
                                                            project_id,
                                                            issue_id: target_issue_id,
                                                        },
                                                    event:
                                                        synapse::somad::SomadEvent::CommentAdded {
                                                            comment: existing,
                                                        },
                                                    peer_tainted: false,
                                                    inbox_principal: None,
                                                });
                                                applied_events += 1;
                                            }
                                        } else {
                                            let comment = synapse::somad::IssueComment {
                                                comment_id: synapse::ids::ItemId::new_v4(),
                                                issue_id: target_issue_id,
                                                parent_comment_id: parent_local,
                                                origin,
                                                body: nc.body.clone(),
                                                actions: Vec::new(),
                                                external_comment_id: Some(
                                                    nc.external_comment_id.clone(),
                                                ),
                                                visibility: nc.visibility,
                                                sync_state:
                                                    synapse::tracker::IssueSyncState::Synced,
                                                source_integrity: integrity,
                                                created_at,
                                            };
                                            let mut batch =
                                                vec![crate::store::StoredEvent::CommentAdded(
                                                    comment.clone(),
                                                )];
                                            if let Some(ref tid) = nc.thread_id {
                                                batch.push(
                                                    crate::store::StoredEvent::ExternalCommentThreadRecorded {
                                                        tracker_alias: binding.tracker.clone(),
                                                        external_comment_id: nc
                                                            .external_comment_id
                                                            .clone(),
                                                        thread_id: tid.clone(),
                                                    },
                                                );
                                            }
                                            let Ok(seq) = store
                                                .append(crate::store::StoredEvent::Batch(batch))
                                            else {
                                                let msg = "failed to persist synced comment to WAL"
                                                    .to_owned();
                                                drop(store);
                                                self.tracker_coord
                                                    .record_sync_outcome(
                                                        project_id,
                                                        Err((ErrorCode::Internal, msg.clone())),
                                                    )
                                                    .await;
                                                return Err(map_err(ErrorCode::Internal, &msg));
                                            };
                                            store.record_broadcast(crate::store::BroadcastEvent {
                                                sequence: seq,
                                                target_hint: crate::store::EventTargetHint::Issue {
                                                    project_id,
                                                    issue_id: target_issue_id,
                                                },
                                                event: synapse::somad::SomadEvent::CommentAdded {
                                                    comment,
                                                },
                                                peer_tainted: false,
                                                inbox_principal: None,
                                            });
                                            applied_events += 1;
                                        }
                                    }
                                }
                                all_pulled_relations.extend(page.relations.clone());
                                for evt in store.drain_broadcasts() {
                                    let _ = self.events_tx.send(evt);
                                }
                                drop(store);
                                let prev_cursor = cursor.clone();
                                if let Some(nc) = page.next_cursor {
                                    cursor = Some(nc);
                                }
                                if let Some(ne) = page.etag {
                                    etag = Some(ne);
                                }
                                if !page.has_more {
                                    scan_complete = true;
                                    break;
                                }
                                if cursor == prev_cursor {
                                    break;
                                }
                            }
                            Err(e) => {
                                if e.retry_after_ms.is_some() {
                                    let health = self
                                        .tracker_coord
                                        .set_rate_limited(project_id, e.retry_after_ms, e.message)
                                        .await;
                                    self.tracker_coord
                                        .record_sync_outcome(project_id, Ok(health.clone()))
                                        .await;
                                    return Ok((
                                        SomadResponse::ProjectSynced {
                                            project_id,
                                            applied_events,
                                            tracker_health: health,
                                        },
                                        Vec::new(),
                                    ));
                                }
                                let redacted = crate::harness::redact_secrets(&e.message);
                                self.tracker_coord
                                    .record_sync_outcome(
                                        project_id,
                                        Err((e.code.clone(), redacted.clone())),
                                    )
                                    .await;
                                return Err(map_err(e.code, &redacted));
                            }
                        }
                    }
                    // Auto-reconcile UnknownOutcome intents ONLY when the full scan completed
                    // (`scan_complete == true`) and exactly one distinct unclaimed upstream
                    // external_id matches `correlation_marker` (`High #3`).
                    if scan_complete {
                        let mut store = self.store.write().await;
                        let pending: Vec<_> = store
                            .state()
                            .create_intents
                            .values()
                            .filter(|i| {
                                i.project_id == project_id
                                    && i.tracker_alias == binding.tracker
                                    && i.state
                                        == synapse::tracker::ExternalCreateIntentState::UnknownOutcome
                            })
                            .cloned()
                            .collect();
                        for mut intent in pending {
                            let mut seen_ids = BTreeSet::new();
                            let mut matched_issue_id: Option<synapse::ids::IssueId> = None;
                            for iss in store.state().issues.values() {
                                if iss.project_id == project_id
                                    && let Some(ext_ref) = &iss.external_ref
                                    && ext_ref.tracker_alias == binding.tracker
                                    && synapse::tracker::extract_intent_marker(&iss.description)
                                        .as_deref()
                                        == Some(intent.correlation_marker.as_str())
                                    && seen_ids.insert(ext_ref.external_id.clone())
                                {
                                    matched_issue_id = Some(iss.issue_id);
                                }
                            }
                            if seen_ids.len() == 1
                                && let Some(matched_id) = matched_issue_id
                                && !store.state().create_intents.values().any(|other| {
                                    other.intent_id != intent.intent_id
                                        && other.state
                                            == synapse::tracker::ExternalCreateIntentState::Committed
                                        && other.resolved_issue_id == Some(matched_id)
                                })
                                && let Some(mut issue) = store.state().issues.get(&matched_id).cloned()
                            {
                                issue.parent_id = intent.draft.parent_id;
                                issue.stage = intent.draft.stage;
                                issue
                                    .human_assignees
                                    .clone_from(&intent.draft.human_assignees);
                                issue.bot_assignee = intent.draft.bot_assignee;
                                issue.revision = issue.revision.saturating_add(1);
                                issue.updated_at = crate::fs_util::now_timestamp();
                                intent.state =
                                    synapse::tracker::ExternalCreateIntentState::Committed;
                                intent.resolved_issue_id = Some(issue.issue_id);
                                let Ok(seq) = store.append(crate::store::StoredEvent::Batch(vec![
                                    crate::store::StoredEvent::IssueUpdated(issue.clone()),
                                    crate::store::StoredEvent::CreateIntentUpserted(
                                        intent.clone(),
                                    ),
                                    crate::store::StoredEvent::CommandRecorded {
                                        principal: intent.principal_uuid,
                                        command_id: intent.command_id.as_uuid(),
                                        request_digest: intent.request_digest,
                                        response: SomadResponse::Issue {
                                            issue: issue.clone(),
                                        },
                                    },
                                ])) else {
                                    let msg =
                                        "failed to persist recovered intent to WAL".to_owned();
                                    drop(store);
                                    self.tracker_coord
                                        .record_sync_outcome(
                                            project_id,
                                            Err((ErrorCode::Internal, msg.clone())),
                                        )
                                        .await;
                                    return Err(map_err(ErrorCode::Internal, &msg));
                                };
                                store.record_broadcast(crate::store::BroadcastEvent {
                                    sequence: seq,
                                    target_hint: crate::store::EventTargetHint::Issue {
                                        project_id,
                                        issue_id: issue.issue_id,
                                    },
                                    event: synapse::somad::SomadEvent::IssueUpdated { issue },
                                    peer_tainted: false,
                                    inbox_principal: None,
                                });
                            }
                        }
                        for evt in store.drain_broadcasts() {
                            let _ = self.events_tx.send(evt);
                        }
                    }
                    // Resolve cross-page relations (additions + removals on complete scan)
                    // AFTER all pulled pages' tasks are materialized.
                    if !all_pulled_relations.is_empty() || scan_complete {
                        let mut store = self.store.write().await;
                        let mut upstream_blocked_by: BTreeMap<
                            synapse::ids::IssueId,
                            BTreeSet<synapse::ids::IssueId>,
                        > = BTreeMap::new();
                        let mut upstream_blocker_owners: BTreeMap<
                            (synapse::ids::IssueId, synapse::ids::IssueId),
                            synapse::ids::IssueId,
                        > = BTreeMap::new();
                        let mut upstream_parents: BTreeMap<
                            synapse::ids::IssueId,
                            synapse::ids::IssueId,
                        > = BTreeMap::new();
                        for rel in &all_pulled_relations {
                            if let (Some(src_id), Some(dst_id)) = (
                                store.lookup_external_issue_id(
                                    tracker_uuid,
                                    &rel.source_external_id,
                                ),
                                store.lookup_external_issue_id(
                                    tracker_uuid,
                                    &rel.target_external_id,
                                ),
                            ) {
                                match rel.kind {
                                    synapse::tracker::NormalizedRelationKind::Blocks => {
                                        upstream_blocked_by
                                            .entry(dst_id)
                                            .or_default()
                                            .insert(src_id);
                                        upstream_blocker_owners.insert((dst_id, src_id), src_id);
                                    }
                                    synapse::tracker::NormalizedRelationKind::BlockedBy => {
                                        upstream_blocked_by
                                            .entry(src_id)
                                            .or_default()
                                            .insert(dst_id);
                                        upstream_blocker_owners.insert((src_id, dst_id), src_id);
                                    }
                                    synapse::tracker::NormalizedRelationKind::Parent => {
                                        upstream_parents.insert(src_id, dst_id);
                                    }
                                }
                            }
                        }
                        for (blocked_id, blockers) in &upstream_blocked_by {
                            if let Some(mut iss) = store.state().issues.get(blocked_id).cloned() {
                                let mut batch = Vec::new();
                                let mut changed = false;
                                for &b in blockers {
                                    if !iss.blocked_by.contains(&b) {
                                        iss.blocked_by.push(b);
                                        changed = true;
                                    }
                                    let owner =
                                        upstream_blocker_owners.get(&(*blocked_id, b)).copied();
                                    let owner_key = format!("{blocked_id}:{b}");
                                    let needs_meta = !store
                                        .state()
                                        .upstream_blocked_by
                                        .get(blocked_id)
                                        .is_some_and(|s| s.contains(&b))
                                        || store
                                            .state()
                                            .upstream_blocker_owners
                                            .get(&owner_key)
                                            .copied()
                                            != owner;
                                    if needs_meta {
                                        batch.push(crate::store::StoredEvent::UpstreamBlockerSet {
                                            blocked_issue_id: *blocked_id,
                                            blocker_issue_id: b,
                                            from_upstream: true,
                                            owner_issue_id: owner,
                                        });
                                    }
                                }
                                if changed {
                                    iss.revision = iss.revision.saturating_add(1);
                                    batch
                                        .push(crate::store::StoredEvent::IssueUpdated(iss.clone()));
                                }
                                if !batch.is_empty()
                                    && let Ok(seq) =
                                        store.append(crate::store::StoredEvent::Batch(batch))
                                    && changed
                                {
                                    applied_events += 1;
                                    store.record_broadcast(crate::store::BroadcastEvent {
                                        sequence: seq,
                                        target_hint: crate::store::EventTargetHint::Issue {
                                            project_id: iss.project_id,
                                            issue_id: iss.issue_id,
                                        },
                                        event: synapse::somad::SomadEvent::IssueUpdated {
                                            issue: iss,
                                        },
                                        peer_tainted: false,
                                        inbox_principal: None,
                                    });
                                }
                            }
                        }
                        for (&child_id, &parent_id) in &upstream_parents {
                            if let Some(mut child) = store.state().issues.get(&child_id).cloned()
                                && child.parent_id != Some(parent_id)
                            {
                                child.parent_id = Some(parent_id);
                                child.revision = child.revision.saturating_add(1);
                                if let Ok(seq) =
                                    store.append(crate::store::StoredEvent::Batch(vec![
                                        crate::store::StoredEvent::UpstreamParentSet {
                                            child_issue_id: child_id,
                                            from_upstream: true,
                                        },
                                        crate::store::StoredEvent::IssueUpdated(child.clone()),
                                    ]))
                                {
                                    applied_events += 1;
                                    store.record_broadcast(crate::store::BroadcastEvent {
                                        sequence: seq,
                                        target_hint: crate::store::EventTargetHint::Issue {
                                            project_id: child.project_id,
                                            issue_id: child.issue_id,
                                        },
                                        event: synapse::somad::SomadEvent::IssueUpdated {
                                            issue: child,
                                        },
                                        peer_tainted: false,
                                        inbox_principal: None,
                                    });
                                }
                            }
                        }
                        if scan_complete && !all_pulled_tasks.is_empty() {
                            let pulled_ids: BTreeSet<synapse::ids::IssueId> = all_pulled_tasks
                                .iter()
                                .map(|(_, iss)| iss.issue_id)
                                .collect();
                            let mut candidate_ids = pulled_ids.clone();
                            candidate_ids.extend(store.state().upstream_blocked_by.keys().copied());
                            for iss_id in candidate_ids {
                                if let Some(mut iss) = store.state().issues.get(&iss_id).cloned() {
                                    let mut batch = Vec::new();
                                    let mut changed = false;
                                    if pulled_ids.contains(&iss_id)
                                        && iss.parent_id.is_some()
                                        && store.state().upstream_parent_ids.contains(&iss_id)
                                        && !upstream_parents.contains_key(&iss_id)
                                    {
                                        iss.parent_id = None;
                                        batch.push(crate::store::StoredEvent::UpstreamParentSet {
                                            child_issue_id: iss_id,
                                            from_upstream: false,
                                        });
                                        changed = true;
                                    }
                                    let empty = BTreeSet::new();
                                    let kept = upstream_blocked_by.get(&iss_id).unwrap_or(&empty);
                                    let tracked = store
                                        .state()
                                        .upstream_blocked_by
                                        .get(&iss_id)
                                        .cloned()
                                        .unwrap_or_default();
                                    for bid in tracked {
                                        let owner_key = format!("{iss_id}:{bid}");
                                        let owner = store
                                            .state()
                                            .upstream_blocker_owners
                                            .get(&owner_key)
                                            .copied()
                                            .unwrap_or(bid);
                                        if pulled_ids.contains(&owner) && !kept.contains(&bid) {
                                            iss.blocked_by.retain(|x| *x != bid);
                                            batch.push(
                                                crate::store::StoredEvent::UpstreamBlockerSet {
                                                    blocked_issue_id: iss_id,
                                                    blocker_issue_id: bid,
                                                    from_upstream: false,
                                                    owner_issue_id: None,
                                                },
                                            );
                                            changed = true;
                                        }
                                    }
                                    if changed {
                                        iss.revision = iss.revision.saturating_add(1);
                                        batch.push(crate::store::StoredEvent::IssueUpdated(
                                            iss.clone(),
                                        ));
                                        if let Ok(seq) =
                                            store.append(crate::store::StoredEvent::Batch(batch))
                                        {
                                            applied_events += 1;
                                            store.record_broadcast(crate::store::BroadcastEvent {
                                                sequence: seq,
                                                target_hint: crate::store::EventTargetHint::Issue {
                                                    project_id: iss.project_id,
                                                    issue_id: iss.issue_id,
                                                },
                                                event: synapse::somad::SomadEvent::IssueUpdated {
                                                    issue: iss,
                                                },
                                                peer_tainted: false,
                                                inbox_principal: None,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        for evt in store.drain_broadcasts() {
                            let _ = self.events_tx.send(evt);
                        }
                    }
                    let now = crate::fs_util::now_timestamp();
                    let pending_outbox_count: u32 = {
                        let s = self.store.read().await;
                        let mut cnt = 0u32;
                        for iss in s.state().issues.values() {
                            if iss.project_id == project_id
                                && let Some(comments) = s.state().comments.get(&iss.issue_id)
                            {
                                cnt = cnt.saturating_add(
                                    u32::try_from(
                                        comments
                                            .iter()
                                            .filter(|c| {
                                                c.sync_state
                                                    == synapse::tracker::IssueSyncState::PendingPush
                                            })
                                            .count(),
                                    )
                                    .unwrap_or(u32::MAX),
                                );
                            }
                        }
                        cnt
                    };
                    if let Some((code, msg)) = flush_error {
                        self.tracker_coord
                            .set_offline_with_outbox(project_id, pending_outbox_count, msg.clone())
                            .await;
                        self.tracker_coord
                            .record_sync_outcome(project_id, Err((code.clone(), msg.clone())))
                            .await;
                        return Err(map_err(code, &msg));
                    }
                    self.tracker_coord
                        .set_online_with_outbox(project_id, now.clone(), pending_outbox_count)
                        .await;
                    let health = self.tracker_coord.get_health(project_id).await;
                    let resp = SomadResponse::ProjectSynced {
                        project_id,
                        applied_events,
                        tracker_health: health.clone(),
                    };
                    {
                        let mut store = self.store.write().await;
                        if store
                            .append(crate::store::StoredEvent::CommandRecorded {
                                principal: ctx.principal_uuid,
                                command_id: command_id.as_uuid(),
                                request_digest: full_digest,
                                response: resp.clone(),
                            })
                            .is_err()
                        {
                            let msg = "failed to persist sync command receipt".to_owned();
                            drop(store);
                            self.tracker_coord
                                .record_sync_outcome(
                                    project_id,
                                    Err((ErrorCode::Internal, msg.clone())),
                                )
                                .await;
                            return Err(map_err(ErrorCode::Internal, &msg));
                        }
                    }
                    checkpoint.cursor = cursor;
                    checkpoint.etag = etag;
                    checkpoint.last_synced_at = Some(now.as_str().to_owned());
                    let _ = checkpoint.save_scoped(&self.state_dir, project_id, &binding_scope);
                    self.tracker_coord
                        .record_sync_outcome(project_id, Ok(health))
                        .await;
                    return Ok((resp, Vec::new()));
                } else if !self
                    .store
                    .read()
                    .await
                    .state()
                    .projects
                    .contains_key(&project_id)
                {
                    return Err(map_err(ErrorCode::NotFound, "project not found"));
                }
                let now = crate::fs_util::now_timestamp();
                self.tracker_coord.set_online(project_id, now).await;
                let health = self.tracker_coord.get_health(project_id).await;
                Ok((
                    SomadResponse::ProjectSynced {
                        project_id,
                        applied_events: 0,
                        tracker_health: health,
                    },
                    Vec::new(),
                ))
            }
            SomadRequest::ListCreateIntents { project_id } => {
                let actor = Self::caller_auth_principal(&policy, ctx);
                if let Some(binding) = policy.project_trackers.get(&project_id) {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        &policy,
                        &binding.tracker,
                        &actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Read) {
                        return Err(map_err(ErrorCode::NotFound, "project not found"));
                    }
                }
                let store = self.store.read().await;
                let create_intents = store.list_create_intents(project_id);
                Ok((SomadResponse::CreateIntents { create_intents }, Vec::new()))
            }
            SomadRequest::ResolveCreateIntent {
                command_id,
                intent_id,
                resolution,
            } => {
                if ctx.role == ConnectionRole::Observer {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "observers cannot resolve create intents",
                    ));
                }
                let actor = Self::caller_auth_principal(&policy, ctx);
                let (inv_guard, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                let _cmd_res = store
                    .reserve_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?;
                let mut intent = store
                    .state()
                    .create_intents
                    .get(&intent_id)
                    .cloned()
                    .ok_or_else(|| map_err(ErrorCode::NotFound, "create intent not found"))?;
                let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                    &policy,
                    &intent.tracker_alias,
                    &actor,
                    &ctx.delegators,
                    &[],
                    None,
                );
                if !eff.contains(&crate::config::TrackerPerm::Write) {
                    return Err(map_err(ErrorCode::NotFound, "create intent not found"));
                }
                if intent.principal_uuid != ctx.principal_uuid
                    && !eff.contains(&crate::config::TrackerPerm::Admin)
                {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "cannot resolve another principal's create intent",
                    ));
                }
                if intent.state != synapse::tracker::ExternalCreateIntentState::UnknownOutcome {
                    return Err(map_err(
                        ErrorCode::RevisionConflict,
                        "create intent is no longer in unknown_outcome state",
                    ));
                }
                let (resp, batch) = match resolution {
                    synapse::tracker::CreateIntentResolution::Discard => {
                        intent.state = synapse::tracker::ExternalCreateIntentState::Discarded;
                        let r = SomadResponse::CreateIntentResolved {
                            intent_id,
                            state: intent.state,
                            issue_id: None,
                            successor_intent_id: None,
                        };
                        (
                            r.clone(),
                            vec![
                                crate::store::StoredEvent::CreateIntentUpserted(intent),
                                crate::store::StoredEvent::CommandRecorded {
                                    principal: ctx.principal_uuid,
                                    command_id: command_id.as_uuid(),
                                    request_digest: full_digest,
                                    response: r,
                                },
                            ],
                        )
                    }
                    synapse::tracker::CreateIntentResolution::AttachExisting { external_id } => {
                        let tracker_uuid =
                            Self::canonical_tracker_uuid(&policy, &intent.tracker_alias);
                        {
                            let Some(provider) =
                                self.tracker_coord.provider(&intent.tracker_alias).await
                            else {
                                return Err(map_err(
                                    ErrorCode::Unavailable,
                                    "external tracker provider is offline; cannot verify issue",
                                ));
                            };
                            let tracker_alias = intent.tracker_alias.clone();
                            let intent_project_id = intent.project_id;
                            drop(store);
                            drop(inv_guard);
                            let fetch =
                                provider.get_task(&external_id, None).await.map_err(|e| {
                                    map_err(e.code, &crate::harness::redact_secrets(&e.message))
                                })?;
                            let Some(remote_task) = fetch.task else {
                                return Err(map_err(
                                    ErrorCode::NotFound,
                                    "referenced external issue was not found upstream",
                                ));
                            };
                            let mut s = self.store.write().await;
                            if let Some(cached) = s
                                .check_persisted_command(
                                    ctx.principal_uuid,
                                    command_id,
                                    &full_digest,
                                )
                                .map_err(|c| map_err(c, "command id check failed"))?
                            {
                                return Ok((cached, Vec::new()));
                            }
                            let Some(current_intent) =
                                s.state().create_intents.get(&intent_id).cloned()
                            else {
                                return Err(map_err(
                                    ErrorCode::NotFound,
                                    "create intent not found",
                                ));
                            };
                            if current_intent.state
                                != synapse::tracker::ExternalCreateIntentState::UnknownOutcome
                            {
                                return Err(map_err(
                                    ErrorCode::RevisionConflict,
                                    "create intent was already resolved",
                                ));
                            }
                            let resolved_cid = s
                                .lookup_external_issue_id(tracker_uuid, &remote_task.external_id)
                                .unwrap_or_else(|| {
                                    synapse::ids::derive_tracker_issue_id(
                                        tracker_uuid,
                                        &remote_task.external_id,
                                    )
                                });
                            if s.state().create_intents.values().any(|other| {
                                other.intent_id != intent.intent_id
                                    && other.state
                                        == synapse::tracker::ExternalCreateIntentState::Committed
                                    && other.resolved_issue_id == Some(resolved_cid)
                            }) {
                                return Err(map_err(
                                    ErrorCode::RevisionConflict,
                                    "external issue is already claimed by another committed intent",
                                ));
                            }
                            let integrity = crate::tracker_sync::classify_task_changes(
                                &policy,
                                &tracker_alias,
                                &remote_task,
                            );
                            let overlay = Some((
                                intent.draft.parent_id,
                                intent.draft.stage,
                                intent.draft.human_assignees.clone(),
                                intent.draft.bot_assignee,
                            ));
                            let (iss, _) = s
                                .materialize_external_task_with_extras(
                                    tracker_uuid,
                                    &tracker_alias,
                                    provider.kind(),
                                    intent_project_id,
                                    &remote_task,
                                    integrity,
                                    overlay,
                                    |mat| {
                                        intent.state =
                                            synapse::tracker::ExternalCreateIntentState::Committed;
                                        intent.resolved_issue_id = Some(mat.issue_id);
                                        let r = SomadResponse::CreateIntentResolved {
                                            intent_id,
                                            state: intent.state,
                                            issue_id: Some(mat.issue_id),
                                            successor_intent_id: None,
                                        };
                                        vec![
                                            crate::store::StoredEvent::CreateIntentUpserted(
                                                intent.clone(),
                                            ),
                                            crate::store::StoredEvent::CommandRecorded {
                                                principal: ctx.principal_uuid,
                                                command_id: command_id.as_uuid(),
                                                request_digest: full_digest.clone(),
                                                response: r,
                                            },
                                            crate::store::StoredEvent::CommandRecorded {
                                                principal: intent.principal_uuid,
                                                command_id: intent.command_id.as_uuid(),
                                                request_digest: intent.request_digest.clone(),
                                                response: SomadResponse::Issue {
                                                    issue: mat.clone(),
                                                },
                                            },
                                        ]
                                    },
                                )
                                .map_err(|c| {
                                    map_err(c, "failed to materialize attached external issue")
                                })?;
                            for evt in s.drain_broadcasts() {
                                let _ = self.events_tx.send(evt);
                            }
                            return Ok((
                                SomadResponse::CreateIntentResolved {
                                    intent_id,
                                    state: synapse::tracker::ExternalCreateIntentState::Committed,
                                    issue_id: Some(iss.issue_id),
                                    successor_intent_id: None,
                                },
                                Vec::new(),
                            ));
                        }
                    }
                    synapse::tracker::CreateIntentResolution::ConfirmNotCreatedAndRetry => {
                        let new_intent_id = Uuid::now_v7();
                        let new_cmd_id = synapse::ids::CommandId::new_v7();
                        let tracker_uuid =
                            Self::canonical_tracker_uuid(&policy, &intent.tracker_alias);
                        let new_marker = synapse::ids::derive_tracker_correlation_marker(
                            tracker_uuid,
                            intent.project_id,
                            &intent.principal_id,
                            new_cmd_id,
                        )
                        .to_string();
                        let successor = crate::tracker_sync::ExternalCreateIntentRecord {
                            intent_id: new_intent_id,
                            principal_uuid: intent.principal_uuid,
                            principal_id: intent.principal_id.clone(),
                            command_id: new_cmd_id,
                            request_digest: intent.request_digest.clone(),
                            tracker_alias: intent.tracker_alias.clone(),
                            project_id: intent.project_id,
                            correlation_marker: new_marker,
                            draft: intent.draft.clone(),
                            state: synapse::tracker::ExternalCreateIntentState::InFlight,
                            created_at: crate::fs_util::now_timestamp(),
                            resolved_issue_id: None,
                            successor_intent_id: None,
                            diagnostic: None,
                        };
                        let successor_clone = successor.clone();
                        intent.state = synapse::tracker::ExternalCreateIntentState::Discarded;
                        intent.successor_intent_id = Some(new_intent_id);
                        let r = SomadResponse::CreateIntentResolved {
                            intent_id,
                            state: intent.state,
                            issue_id: None,
                            successor_intent_id: Some(new_intent_id),
                        };
                        let batch = vec![
                            crate::store::StoredEvent::CreateIntentUpserted(intent),
                            crate::store::StoredEvent::CreateIntentUpserted(successor),
                            crate::store::StoredEvent::CommandRecorded {
                                principal: ctx.principal_uuid,
                                command_id: command_id.as_uuid(),
                                request_digest: full_digest,
                                response: r.clone(),
                            },
                        ];
                        store
                            .append(crate::store::StoredEvent::Batch(batch))
                            .map_err(|_| {
                                map_err(ErrorCode::Internal, "failed to resolve create intent")
                            })?;
                        drop(store);
                        drop(inv_guard);
                        if let Some(provider) = self
                            .tracker_coord
                            .provider(&successor_clone.tracker_alias)
                            .await
                            && provider.kind() != synapse::tracker::TrackerProviderKind::Soma
                        {
                            let draft = synapse::tracker::NormalizedTaskDraft {
                                title: successor_clone.draft.title.clone(),
                                body: Some(successor_clone.draft.description.clone()),
                                status: synapse::tracker::NormalizedStatusTarget {
                                    state: synapse::tracker::NormalizedTaskState::Open,
                                    status_key: "todo".to_owned(),
                                    state_reason: None,
                                    remove_status_labels: Vec::new(),
                                },
                                labels: successor_clone.draft.labels.clone(),
                                assignee_ids: Vec::new(),
                                priority: Some(
                                    Self::priority_to_wire(successor_clone.draft.priority)
                                        .to_owned(),
                                ),
                            };
                            let obo = synapse::tracker::OboProvenance {
                                actor_principal_id: ctx.principal_uuid,
                                delegators: ctx.delegators.iter().map(|d| d.id).collect(),
                                on_behalf_of_external_user_id: None,
                                effective_perms: crate::tracker_sync::perms_to_wire(&eff),
                            };
                            let mut succ = successor_clone;
                            match provider
                                .create_task(
                                    succ.command_id.as_uuid(),
                                    &succ.correlation_marker,
                                    &draft,
                                    &obo,
                                )
                                .await
                            {
                                Ok(receipt) => {
                                    let mut store = self.store.write().await;
                                    let succ_alias = succ.tracker_alias.clone();
                                    let succ_project_id = succ.project_id;
                                    let overlay = Some((
                                        succ.draft.parent_id,
                                        succ.draft.stage,
                                        succ.draft.human_assignees.clone(),
                                        succ.draft.bot_assignee,
                                    ));
                                    let _ = store.materialize_external_task_with_extras(
                                        tracker_uuid,
                                        &succ_alias,
                                        provider.kind(),
                                        succ_project_id,
                                        &receipt.task,
                                        synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
                                        overlay,
                                        |iss| {
                                            succ.state = synapse::tracker::ExternalCreateIntentState::Committed;
                                            succ.resolved_issue_id = Some(iss.issue_id);
                                            vec![
                                                crate::store::StoredEvent::CreateIntentUpserted(
                                                    succ.clone(),
                                                ),
                                                crate::store::StoredEvent::CommandRecorded {
                                                    principal: succ.principal_uuid,
                                                    command_id: succ.command_id.as_uuid(),
                                                    request_digest: succ.request_digest.clone(),
                                                    response: SomadResponse::Issue {
                                                        issue: iss.clone(),
                                                    },
                                                },
                                            ]
                                        },
                                    );
                                    for evt in store.drain_broadcasts() {
                                        let _ = self.events_tx.send(evt);
                                    }
                                }
                                Err(e) => {
                                    let mut store = self.store.write().await;
                                    succ.state = if e.outcome_unknown {
                                        synapse::tracker::ExternalCreateIntentState::UnknownOutcome
                                    } else {
                                        synapse::tracker::ExternalCreateIntentState::Rejected
                                    };
                                    succ.diagnostic =
                                        Some(crate::harness::redact_secrets(&e.message));
                                    let _ = store.upsert_create_intent(succ);
                                }
                            }
                        }
                        return Ok((r, Vec::new()));
                    }
                };
                store
                    .append(crate::store::StoredEvent::Batch(batch))
                    .map_err(|_| map_err(ErrorCode::Internal, "failed to resolve create intent"))?;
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
                    profile_id: None,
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
                let (_inv, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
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
                            approved_by: None,
                            approved_at: None,
                            thread_id: None,
                            bound_roster_revision: None,
                            initiator_principal_id: Some(ctx.principal_uuid),
                            require_distinct_approver: false,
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
                let run = store
                    .mark_run_running(run_id)
                    .map_err(|c| map_err(c, "mark run running failed"))?
                    .unwrap_or(run);
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);

                let resp = SomadResponse::Run { run };
                let cancel = CancellationToken::new();
                self.active_runs.lock().await.insert(run_id, cancel.clone());
                let node = Arc::clone(self);
                let caller_uuid = ctx.principal_uuid;
                tokio::spawn(async move {
                    let _ = node
                        .execute_and_finish_run_inner(
                            run_id,
                            issue_id,
                            bot_id,
                            caller_uuid,
                            None,
                            false,
                            Some((caller_uuid, command_id, full_digest)),
                            cancel,
                        )
                        .await;
                });
                Ok((resp, Vec::new()))
            }
            SomadRequest::CancelRun { command_id, run_id } => {
                let (_inv, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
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
                drop(store);
                // Signal cancellation ONLY after command validation and durable persist succeed.
                if let Some(cancel) = self.active_runs.lock().await.remove(&run_id) {
                    cancel.cancel();
                }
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
                    let invites = self.invites.lock().await;
                    if invites.has_command_key(ctx.principal_uuid, command_id)
                        || invites.has_command_key(policy.host_id, command_id)
                    {
                        return Err(map_err(
                            ErrorCode::CommandIdTaken,
                            "command_id already used by an invite command",
                        ));
                    }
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
                            profile_id: None,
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

                let (_inv, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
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
                    let (_inv, mut store) = self
                        .lock_store_for_command(id, ctx, policy.host_id, command_id)
                        .await?;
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
                        let (_inv, mut store) = self
                            .lock_store_for_command(id, ctx, policy.host_id, command_id)
                            .await?;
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
                        let (_inv, mut store) = self
                            .lock_store_for_command(id, ctx, policy.host_id, command_id)
                            .await?;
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
                let (_inv, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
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
                let (_inv, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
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
                let decision_check = if let Some(bound_rev) = meta.bound_roster_revision {
                    let current_rev = meta
                        .thread_id
                        .and_then(|tid| store.state().sessions.get(&tid))
                        .and_then(|s| match &s.kind {
                            SessionKind::GroupRoom {
                                roster_revision, ..
                            } => Some(*roster_revision),
                            _ => None,
                        })
                        .unwrap_or(u64::MAX);
                    let initiator = meta
                        .initiator_principal_id
                        .map(|pid| AuthPrincipal::local_human(policy.host_id, pid));
                    crate::authz::decide_group_approval(
                        &policy,
                        ctx.trust,
                        &ctx.role,
                        &approver,
                        initiator.as_ref(),
                        meta.require_distinct_approver,
                        &meta.target_bot_slug,
                        &meta.required_approver_circles,
                        &meta.payload_sha256,
                        &meta.payload_sha256,
                        meta.policy_generation,
                        bound_rev,
                        current_rev,
                    )
                } else {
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
                };
                if let Err(code) = decision_check {
                    if code == ErrorCode::ApprovalExpired
                        && let Ok(Some(expired)) = store.expire_approval(approval_id)
                    {
                        for evt in store.drain_broadcasts() {
                            let _ = self.events_tx.send(evt);
                        }
                        let expired_state = expired.state;
                        drop(store);
                        if let Some(tx) = self.approval_waiters.lock().await.remove(&approval_id) {
                            let _ = tx.send(expired_state);
                        }
                    }
                    return Err(map_err(code, "approval decision denied"));
                }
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
                let final_approval_state = approval.state;
                let resp = SomadResponse::Approval { approval };
                drop(store);
                // Wake any live harness permission waiter blocked on this ApprovalId.
                if let Some(tx) = self.approval_waiters.lock().await.remove(&approval_id) {
                    let _ = tx.send(final_approval_state);
                }
                if let Some((run, held)) = release_run {
                    let cancel = CancellationToken::new();
                    self.active_runs
                        .lock()
                        .await
                        .insert(run.run_id, cancel.clone());
                    let node = Arc::clone(self);
                    tokio::spawn(async move {
                        let _ = node
                            .execute_and_finish_run_inner(
                                run.run_id,
                                held.issue_id,
                                held.bot_id,
                                held.principal,
                                None,
                                false,
                                Some((held.principal, held.command_id, held.request_digest)),
                                cancel,
                            )
                            .await;
                    });
                }
                Ok((resp, Vec::new()))
            }
            SomadRequest::SendChatMessage {
                command_id,
                thread_id,
                text,
                mentions,
                reply_to_turn_id,
                delivery_mode,
                target_turn_id,
                human_only,
                expected_roster_revision,
                expected_settings_revision,
            } => {
                let actor = Self::caller_auth_principal(&policy, ctx);
                let (_inv, mut store) = self
                    .lock_store_for_command(id, ctx, policy.host_id, command_id)
                    .await?;
                if let Some(cached) = store
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }
                if !Self::is_thread_authorized(&policy, ctx, &actor, &store, thread_id) {
                    return Err(map_err(ErrorCode::NotFound, "thread not found"));
                }
                let session_snapshot = store.state().sessions.get(&thread_id).cloned();
                if let Some(SessionKind::GroupRoom {
                    workspace_id,
                    roster_revision,
                    settings_revision,
                    trigger_mode,
                    lead_bot_id,
                    human_members,
                    bot_participants,
                    archived,
                    ..
                }) = session_snapshot.as_ref().map(|s| s.kind.clone())
                {
                    if archived {
                        return Err(map_err(ErrorCode::Forbidden, "group room is archived"));
                    }
                    let member_role =
                        crate::group_room::find_member_role(&human_members, &actor)
                            .ok_or_else(|| map_err(ErrorCode::NotFound, "thread not found"))?;
                    if member_role == synapse::somad::RoomRole::Observer
                        || ctx.role.effective_role() == &ConnectionRole::Observer
                    {
                        return Err(map_err(
                            ErrorCode::Forbidden,
                            "observers cannot send messages in a group room",
                        ));
                    }
                    if expected_roster_revision != Some(roster_revision)
                        || expected_settings_revision != Some(settings_revision)
                    {
                        return Err(map_err(
                            ErrorCode::RevisionConflict,
                            "stale or missing expected_roster_revision / expected_settings_revision",
                        ));
                    }
                    let live_obs = self.live_room_observers(thread_id).await;
                    let viewers = crate::group_room::room_viewers(&human_members, &live_obs);
                    let conf_audience: BTreeSet<String> = viewers
                        .iter()
                        .map(|p| crate::authz::canonical_viewer_id(policy.host_id, p))
                        .collect();
                    let parsed_mentions = crate::group_room::parse_mentions(
                        &text,
                        &human_members,
                        &bot_participants,
                        &mentions,
                    );
                    let dispatch_override = if human_only {
                        synapse::somad::DispatchOverrideWire::HumanOnly
                    } else {
                        synapse::somad::DispatchOverrideWire::Default
                    };

                    match delivery_mode {
                        synapse::somad::ChatDeliveryMode::Queue => {
                            if target_turn_id.is_some() {
                                return Err(map_err(
                                    ErrorCode::Malformed,
                                    "target_turn_id must be omitted for queue delivery_mode",
                                ));
                            }
                        }
                        synapse::somad::ChatDeliveryMode::Steer => {
                            let Some(tid) = target_turn_id else {
                                return Err(map_err(
                                    ErrorCode::RevisionConflict,
                                    "steer requires explicit active target_turn_id",
                                ));
                            };
                            let mut active = self.active_room_turns.lock().await;
                            let room_turns = active.get_mut(&thread_id);
                            let Some(target) = room_turns.and_then(|m| m.get_mut(&tid)) else {
                                let exists_anywhere = active.values().any(|m| m.contains_key(&tid));
                                if exists_anywhere {
                                    return Err(map_err(
                                        ErrorCode::NotFound,
                                        "target_turn_id belongs to a different thread",
                                    ));
                                }
                                let already_committed = store
                                    .state()
                                    .turns
                                    .get(&thread_id)
                                    .is_some_and(|v| v.iter().any(|t| t.turn_id == tid));
                                if already_committed
                                    || self.failed_turns.read().await.contains(&tid)
                                {
                                    return Err(map_err(
                                        ErrorCode::RevisionConflict,
                                        "target_turn_id is already finished or cancelled",
                                    ));
                                }
                                return Err(map_err(ErrorCode::NotFound, "unknown target_turn_id"));
                            };
                            if target.state != "running" {
                                return Err(map_err(
                                    ErrorCode::RevisionConflict,
                                    "target_turn_id is queued and not yet running",
                                ));
                            }
                            // Validate session continuation BEFORE mutating target or cancelling (#1, #2, #3).
                            let live_sid = target.external_session_id.clone();
                            let stored_binding =
                                store.get_harness_session(&thread_id.to_string(), target.bot_id);
                            let bot_cfg_opt = policy
                                .bots_by_slug
                                .values()
                                .find(|b| b.id == target.bot_id.as_uuid());
                            let live_cfg = self.live_config.read().await.clone();
                            let (adapter_kind, provider_fp, aud_cwd) =
                                if let Some(bot_cfg) = bot_cfg_opt {
                                    let profile = crate::config::resolve_scoped_bot_harness_profile(
                                        &live_cfg,
                                        &bot_cfg.slug,
                                        None,
                                        None,
                                        false,
                                    );
                                    let adapter = adapter_for_profile(&profile);
                                    let fp = crate::harness::compute_provider_fingerprint(
                                        adapter.kind(),
                                        &profile,
                                    );
                                    let aud_hash = crate::group_room::audience_hash(&conf_audience);
                                    let cwd = crate::group_room::group_room_sandbox_cwd(
                                        self.worktrees.sandboxes_root(),
                                        thread_id,
                                        target.bot_id,
                                        &aud_hash,
                                    );
                                    (Some(adapter.kind()), Some(fp), Some(cwd))
                                } else {
                                    (None, None, None)
                                };
                            let steer_sid = if let Some(sid) = live_sid {
                                if target.session_policy_generation
                                    != Some(policy.policy_generation)
                                    || target.session_provider_fingerprint.as_deref()
                                        != provider_fp.as_deref()
                                {
                                    return Err(map_err(
                                        ErrorCode::RevisionConflict,
                                        "cannot steer turn after policy generation or provider fingerprint changed",
                                    ));
                                }
                                sid
                            } else if let (Some(b), Some(ak), Some(fp), Some(cwd)) = (
                                stored_binding.as_ref(),
                                adapter_kind,
                                provider_fp.as_deref(),
                                aud_cwd.as_deref(),
                            ) && b.can_resume(
                                ak,
                                cwd,
                                &conf_audience,
                                policy.policy_generation,
                                fp,
                            ) {
                                b.external_session_id.clone()
                            } else {
                                return Err(map_err(
                                    ErrorCode::RevisionConflict,
                                    "cannot steer turn without resumable harness session",
                                ));
                            };
                            let mut steered_delegators = target.delegators.clone();
                            if !steered_delegators.contains(&actor) {
                                steered_delegators.push(actor);
                            }
                            let (
                                steered_bot_id,
                                steered_prompt,
                                steered_cancel,
                                steered_peer_tainted,
                                steered_initiator,
                            ) = (
                                target.bot_id,
                                // Send only the new guidance so the resumed harness session preserves
                                // completed work instead of repeating the original action.
                                format!("[Steer guidance]: {text}"),
                                target.cancel_token.clone(),
                                target.peer_tainted,
                                target.initiator,
                            );
                            // Pre-build the steered replacement and queue snapshot BEFORE committing
                            // the message + receipt + RoomTurnQueueUpdated in ONE atomic WAL batch.
                            let new_bot_turn_id = TurnId::new_v4();
                            let new_cancel = CancellationToken::new();
                            let new_active_turn = crate::group_room::ActiveRoomTurn {
                                turn_id: new_bot_turn_id,
                                thread_id,
                                bot_id: steered_bot_id,
                                initiator: steered_initiator,
                                delegators: steered_delegators.clone(),
                                conf_audience: conf_audience.clone(),
                                roster_revision,
                                cancel_token: new_cancel.clone(),
                                peer_tainted: steered_peer_tainted,
                                state: "queued".to_owned(),
                                steer_guidance: vec![text.clone()],
                                prompt_text: steered_prompt.clone(),
                                external_session_id: Some(steer_sid.clone()),
                                session_policy_generation: Some(policy.policy_generation),
                                session_provider_fingerprint: provider_fp.clone(),
                                admission_order: crate::group_room::next_admission_order(),
                            };
                            let mut staged: Vec<&crate::group_room::ActiveRoomTurn> = active
                                .get(&thread_id)
                                .into_iter()
                                .flat_map(|m| m.values())
                                .filter(|t| t.turn_id != tid)
                                .collect();
                            staged.push(&new_active_turn);
                            staged.sort_by_key(|t| (t.admission_order, t.turn_id));
                            let queue: Vec<_> = staged
                                .into_iter()
                                .map(|t| t.to_wire(policy.host_id))
                                .collect();
                            let origin = EventStore::local_human_origin(
                                &policy.daemon_name,
                                &ctx.principal_id,
                                ctx.principal_uuid,
                            );
                            let (turn, seq) = store
                                .commit_group_room_turn_with_events(
                                    thread_id,
                                    TurnId::new_v4(),
                                    ItemId::new_v4(),
                                    origin,
                                    text,
                                    session_snapshot.as_ref().is_some_and(|s| s.peer_tainted),
                                    roster_revision,
                                    conf_audience.clone(),
                                    parsed_mentions,
                                    reply_to_turn_id,
                                    Some(dispatch_override),
                                    Some(HostId::from_uuid(policy.host_id)),
                                    None,
                                    Some((ctx.principal_uuid, command_id, full_digest)),
                                    vec![(
                                        crate::store::StoredEvent::RoomTurnQueueUpdated {
                                            thread_id,
                                            queue: queue.clone(),
                                        },
                                        synapse::somad::SomadEvent::RoomTurnQueueUpdated {
                                            thread_id,
                                            queue,
                                        },
                                    )],
                                )
                                .map_err(|c| map_err(c, "group chat steer commit failed"))?;
                            // Now that the atomic WAL batch succeeded, cancel the unsteered turn,
                            // replace it in active_room_turns, and unconditionally bind the live session.
                            steered_cancel.cancel();
                            if let Some(m) = active.get_mut(&thread_id) {
                                m.remove(&tid);
                            }
                            active
                                .entry(thread_id)
                                .or_default()
                                .insert(new_bot_turn_id, new_active_turn);
                            if let (Some(ak), Some(fp), Some(cwd)) =
                                (adapter_kind, provider_fp, aud_cwd)
                            {
                                let _ = store.bind_harness_session(
                                    &thread_id.to_string(),
                                    steered_bot_id,
                                    HarnessSessionBinding {
                                        adapter_kind: ak,
                                        external_session_id: steer_sid,
                                        cwd,
                                        audience_principals: conf_audience.clone(),
                                        policy_generation: policy.policy_generation,
                                        provider_fingerprint: fp,
                                    },
                                );
                            }
                            drop(active);
                            self.failed_turns.write().await.insert(tid);
                            let _ = self.thread_resync_tx.send((thread_id, tid));
                            // Propagate narrowed delegators immediately to active_bot_turns.
                            if let Some(bot_turns) = self
                                .active_bot_turns
                                .lock()
                                .await
                                .get_mut(&steered_bot_id.as_uuid())
                                && let Some(bt) = bot_turns.iter_mut().find(|b| b.turn_id == tid)
                            {
                                bt.delegators.clone_from(&steered_delegators);
                            }
                            for evt in store.drain_broadcasts() {
                                let _ = self.events_tx.send(evt);
                            }
                            drop(store);
                            let node = Arc::clone(self);
                            let admission_aud = conf_audience.clone();
                            tokio::spawn(async move {
                                node.execute_chat_bot_turn_inner(
                                    thread_id,
                                    steered_bot_id,
                                    steered_initiator,
                                    workspace_id,
                                    steered_prompt,
                                    steered_peer_tainted,
                                    Some((
                                        new_bot_turn_id,
                                        new_cancel,
                                        admission_aud,
                                        roster_revision,
                                        steered_delegators,
                                    )),
                                )
                                .await;
                            });
                            return Ok((
                                SomadResponse::ChatAccepted {
                                    turn_id: turn.turn_id,
                                    sequence: seq,
                                },
                                Vec::new(),
                            ));
                        }
                        synapse::somad::ChatDeliveryMode::Interrupt => {
                            let Some(tid) = target_turn_id else {
                                return Err(map_err(
                                    ErrorCode::RevisionConflict,
                                    "interrupt requires explicit active target_turn_id",
                                ));
                            };
                            let mut active = self.active_room_turns.lock().await;
                            let Some(target) = active
                                .get_mut(&thread_id)
                                .and_then(|m| m.get(&tid))
                                .cloned()
                            else {
                                let exists_anywhere = active.values().any(|m| m.contains_key(&tid));
                                if exists_anywhere {
                                    return Err(map_err(
                                        ErrorCode::NotFound,
                                        "target_turn_id belongs to a different thread",
                                    ));
                                }
                                let already_committed = store
                                    .state()
                                    .turns
                                    .get(&thread_id)
                                    .is_some_and(|v| v.iter().any(|t| t.turn_id == tid));
                                if already_committed
                                    || self.failed_turns.read().await.contains(&tid)
                                {
                                    return Err(map_err(
                                        ErrorCode::RevisionConflict,
                                        "target_turn_id is already finished or cancelled",
                                    ));
                                }
                                return Err(map_err(ErrorCode::NotFound, "unknown target_turn_id"));
                            };
                            if target.state != "running" {
                                return Err(map_err(
                                    ErrorCode::RevisionConflict,
                                    "target_turn_id is queued and not yet running",
                                ));
                            }
                            let target_bot_slug = bot_participants
                                .iter()
                                .find(|b| b.bot_id == target.bot_id)
                                .map_or("", |b| b.slug.as_str());
                            let has_approve = ctx.trust != TransportTrust::PeerTls
                                && actor.issuer == policy.host_id
                                && actor.kind == crate::config::PrincipalKind::Human
                                && policy.grant_tier(&actor, target_bot_slug)
                                    == crate::config::BotCapTier::Approve;
                            if target.initiator != actor
                                && member_role != synapse::somad::RoomRole::Owner
                                && !has_approve
                            {
                                return Err(map_err(
                                    ErrorCode::Forbidden,
                                    "only turn initiator, room owner, or Approve holder may interrupt",
                                ));
                            }
                            let interrupt_cancel = target.cancel_token.clone();
                            let mut staged: Vec<&crate::group_room::ActiveRoomTurn> = active
                                .get(&thread_id)
                                .into_iter()
                                .flat_map(|m| m.values())
                                .filter(|t| t.turn_id != tid)
                                .collect();
                            staged.sort_by_key(|t| (t.admission_order, t.turn_id));
                            let queue: Vec<_> = staged
                                .into_iter()
                                .map(|t| t.to_wire(policy.host_id))
                                .collect();
                            // Commit message + receipt + RoomTurnCancelled + RoomTurnQueueUpdated
                            // in ONE atomic WAL batch BEFORE cancelling or mutating live state.
                            let origin = EventStore::local_human_origin(
                                &policy.daemon_name,
                                &ctx.principal_id,
                                ctx.principal_uuid,
                            );
                            let (turn, seq) = store
                                .commit_group_room_turn_with_events(
                                    thread_id,
                                    TurnId::new_v4(),
                                    ItemId::new_v4(),
                                    origin,
                                    text,
                                    session_snapshot.as_ref().is_some_and(|s| s.peer_tainted),
                                    roster_revision,
                                    conf_audience,
                                    parsed_mentions,
                                    reply_to_turn_id,
                                    Some(dispatch_override),
                                    Some(HostId::from_uuid(policy.host_id)),
                                    None,
                                    Some((ctx.principal_uuid, command_id, full_digest)),
                                    vec![
                                        (
                                            crate::store::StoredEvent::RoomTurnCancelled {
                                                thread_id,
                                                turn_id: tid,
                                                reason: synapse::somad::RoomTurnCancelReason::Interrupted,
                                            },
                                            synapse::somad::SomadEvent::RoomTurnCancelled {
                                                thread_id,
                                                turn_id: tid,
                                                reason: synapse::somad::RoomTurnCancelReason::Interrupted,
                                            },
                                        ),
                                        (
                                            crate::store::StoredEvent::RoomTurnQueueUpdated {
                                                thread_id,
                                                queue: queue.clone(),
                                            },
                                            synapse::somad::SomadEvent::RoomTurnQueueUpdated {
                                                thread_id,
                                                queue,
                                            },
                                        ),
                                    ],
                                )
                                .map_err(|c| map_err(c, "group chat interrupt commit failed"))?;
                            interrupt_cancel.cancel();
                            if let Some(m) = active.get_mut(&thread_id) {
                                m.remove(&tid);
                            }
                            drop(active);
                            self.failed_turns.write().await.insert(tid);
                            let _ = self.thread_resync_tx.send((thread_id, tid));
                            for evt in store.drain_broadcasts() {
                                let _ = self.events_tx.send(evt);
                            }
                            return Ok((
                                SomadResponse::ChatAccepted {
                                    turn_id: turn.turn_id,
                                    sequence: seq,
                                },
                                Vec::new(),
                            ));
                        }
                    }

                    let origin = EventStore::local_human_origin(
                        &policy.daemon_name,
                        &ctx.principal_id,
                        ctx.principal_uuid,
                    );
                    let peer_tainted = session_snapshot.as_ref().is_some_and(|s| s.peer_tainted)
                        || ctx.trust == TransportTrust::PeerTls;
                    let target_bots = crate::group_room::select_target_bots(
                        trigger_mode,
                        lead_bot_id,
                        &bot_participants,
                        &parsed_mentions,
                        human_only,
                    );
                    // Pre-build queued bot turns and commit TurnCommitted + receipt +
                    // RoomTurnQueueUpdated in ONE atomic WAL batch BEFORE mutating active_room_turns.
                    let mut staged_turns = Vec::with_capacity(target_bots.len());
                    for bot_id in target_bots {
                        let bot_turn_id = TurnId::new_v4();
                        let cancel_token = CancellationToken::new();
                        staged_turns.push(crate::group_room::ActiveRoomTurn {
                            turn_id: bot_turn_id,
                            thread_id,
                            bot_id,
                            initiator: actor,
                            delegators: vec![actor],
                            conf_audience: conf_audience.clone(),
                            roster_revision,
                            cancel_token,
                            peer_tainted,
                            state: "queued".to_owned(),
                            steer_guidance: Vec::new(),
                            prompt_text: text.clone(),
                            external_session_id: None,
                            session_policy_generation: None,
                            session_provider_fingerprint: None,
                            admission_order: crate::group_room::next_admission_order(),
                        });
                    }
                    let mut active = self.active_room_turns.lock().await;
                    let extra_events = if staged_turns.is_empty() {
                        Vec::new()
                    } else {
                        let mut staged: Vec<&crate::group_room::ActiveRoomTurn> = active
                            .get(&thread_id)
                            .into_iter()
                            .flat_map(|m| m.values())
                            .collect();
                        staged.extend(staged_turns.iter());
                        staged.sort_by_key(|t| (t.admission_order, t.turn_id));
                        let queue: Vec<_> = staged
                            .into_iter()
                            .map(|t| t.to_wire(policy.host_id))
                            .collect();
                        vec![(
                            crate::store::StoredEvent::RoomTurnQueueUpdated {
                                thread_id,
                                queue: queue.clone(),
                            },
                            synapse::somad::SomadEvent::RoomTurnQueueUpdated { thread_id, queue },
                        )]
                    };
                    let (turn, seq) = store
                        .commit_group_room_turn_with_events(
                            thread_id,
                            TurnId::new_v4(),
                            ItemId::new_v4(),
                            origin,
                            text.clone(),
                            peer_tainted,
                            roster_revision,
                            conf_audience.clone(),
                            parsed_mentions.clone(),
                            reply_to_turn_id,
                            Some(dispatch_override),
                            Some(HostId::from_uuid(policy.host_id)),
                            None,
                            Some((ctx.principal_uuid, command_id, full_digest)),
                            extra_events,
                        )
                        .map_err(|c| map_err(c, "group chat commit failed"))?;
                    let mut scheduled = Vec::with_capacity(staged_turns.len());
                    if !staged_turns.is_empty() {
                        let room_map = active.entry(thread_id).or_default();
                        for t in staged_turns {
                            scheduled.push((t.bot_id, t.turn_id, t.cancel_token.clone()));
                            room_map.insert(t.turn_id, t);
                        }
                    }
                    drop(active);
                    for evt in store.drain_broadcasts() {
                        let _ = self.events_tx.send(evt);
                    }
                    let resp = SomadResponse::ChatAccepted {
                        turn_id: turn.turn_id,
                        sequence: seq,
                    };
                    drop(store);

                    // Clear sender's typing presence on send (zero WAL write).
                    let sender_id = crate::authz::canonical_viewer_id(policy.host_id, &actor);
                    self.clear_room_presence(thread_id, &sender_id).await;

                    for (bot_id, bot_turn_id, cancel_token) in scheduled {
                        let node = Arc::clone(self);
                        let prompt_text = text.clone();
                        let admission_aud = conf_audience.clone();
                        let turn_delegators = vec![actor];
                        tokio::spawn(async move {
                            node.execute_chat_bot_turn_inner(
                                thread_id,
                                bot_id,
                                actor,
                                workspace_id,
                                prompt_text,
                                peer_tainted,
                                Some((
                                    bot_turn_id,
                                    cancel_token,
                                    admission_aud,
                                    roster_revision,
                                    turn_delegators,
                                )),
                            )
                            .await;
                        });
                    }
                    return Ok((resp, Vec::new()));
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
                let session_kind = store
                    .state()
                    .sessions
                    .get(&thread_id)
                    .map(|s| s.kind.clone());
                let workspace_id =
                    store
                        .state()
                        .sessions
                        .get(&thread_id)
                        .and_then(|s| match &s.kind {
                            SessionKind::ProjectChat { workspace_id, .. } => Some(*workspace_id),
                            SessionKind::GroupRoom { workspace_id, .. } => *workspace_id,
                            SessionKind::Standing { .. }
                            | SessionKind::InternalRoutingThread { .. } => None,
                        });
                let peer_tainted = store
                    .state()
                    .sessions
                    .get(&thread_id)
                    .is_some_and(|s| s.peer_tainted);
                let resp = SomadResponse::ChatAccepted {
                    turn_id: turn.turn_id,
                    sequence: seq,
                };
                drop(store);
                let bound_bot_id = match session_kind {
                    Some(SessionKind::Standing { bot_id }) => bot_id,
                    Some(SessionKind::ProjectChat { lead_bot_id, .. }) => Some(lead_bot_id),
                    Some(SessionKind::InternalRoutingThread { lead_bot_id, .. }) => {
                        Some(lead_bot_id)
                    }
                    Some(SessionKind::GroupRoom { .. }) | None => None,
                };
                if let Some(bot_id) = bound_bot_id {
                    let node = Arc::clone(self);
                    let caller_uuid = ctx.principal_uuid;
                    let prompt_text = text.clone();
                    tokio::spawn(async move {
                        node.execute_chat_bot_turn(
                            thread_id,
                            bot_id,
                            caller_uuid,
                            workspace_id,
                            prompt_text,
                            peer_tainted,
                        )
                        .await;
                    });
                }
                Ok((resp, Vec::new()))
            }
            SomadRequest::ListSessions {
                limit,
                profile_id,
                include_internal_routing,
                ..
            } => {
                let store = self.store.read().await;
                let include_tainted = can_read_peer_tainted_thread(true, &ctx.role, false);
                let sessions = store
                    .state()
                    .sessions
                    .values()
                    .filter(|s| match &s.kind {
                        SessionKind::Standing { .. } => true,
                        SessionKind::InternalRoutingThread { profile_id: sp, .. } => {
                            include_internal_routing && profile_id.is_none_or(|req_p| req_p == *sp)
                        }
                        SessionKind::ProjectChat { .. } => false,
                        SessionKind::GroupRoom { human_members, .. } => {
                            let actor = Self::caller_auth_principal(&policy, ctx);
                            crate::group_room::find_member_role(human_members, &actor).is_some()
                        }
                    })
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
                let v_now_ids: BTreeSet<String> = match &session.kind {
                    SessionKind::GroupRoom { human_members, .. } => {
                        let live_obs = self.live_room_observers(thread_id).await;
                        crate::group_room::room_viewers(human_members, &live_obs)
                            .iter()
                            .map(|p| crate::authz::canonical_viewer_id(policy.host_id, p))
                            .collect()
                    }
                    _ => BTreeSet::new(),
                };
                let turns = store
                    .state()
                    .turns
                    .get(&thread_id)
                    .map(|v| {
                        v.iter()
                            .filter(|t| {
                                t.sequence.0 < max_seq
                                    && crate::group_room::is_turn_visible_to_member(
                                        &session, t, &actor, &v_now_ids,
                                    )
                            })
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
            SomadRequest::CreatePairingCode {
                label,
                person_id,
                role,
                ..
            } => {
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
                let resolved_person_id = match person_id {
                    Some(pid) => {
                        let raw = pid.as_uuid();
                        if !policy.humans_by_id.contains_key(&raw)
                            && self.config.mode != crate::config::DeploymentMode::Personal
                        {
                            return Err(map_err(
                                ErrorCode::Malformed,
                                "person_id must reference a declared human principal",
                            ));
                        }
                        Some(raw)
                    }
                    None if self.config.mode == crate::config::DeploymentMode::Personal => {
                        let (_, owner_uuid) = self.owner_principal_identity().await;
                        Some(owner_uuid)
                    }
                    None => {
                        return Err(map_err(
                            ErrorCode::Malformed,
                            "person_id is required when mode is standard or organization",
                        ));
                    }
                };
                let (code, expires_str) = self
                    .pairing
                    .create_code(label, resolved_person_id, role)
                    .await;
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
            SomadRequest::GetBotHarnessConfig {
                bot_id,
                scope,
                profile_id,
            } => {
                let _reload_guard = self.policy_reload_lock.lock().await;
                let (policy, live_cfg) = {
                    let p = self.policy.read().await.clone();
                    let c = self.live_config.read().await.clone();
                    (p, c)
                };
                let Some(bot_slug) = policy.bots_by_id.get(&bot_id.as_uuid()).cloned() else {
                    return Err(map_err(ErrorCode::NotFound, "bot not found"));
                };
                if let Err(reason) =
                    authorize_bot_harness_admin(&policy, self.owner.as_ref(), ctx, &bot_slug)
                {
                    if let Some(ref mut ledger) = *self.audit.lock().await {
                        let _ = ledger.record(
                            policy.policy_generation,
                            ctx.principal_uuid,
                            "bot_harness_config.read",
                            &bot_slug,
                            false,
                            reason,
                        );
                    }
                    return Err(map_err(ErrorCode::Forbidden, reason));
                }
                let project_slug = match &scope {
                    synapse::somad::BotHarnessScope::InternalRoutingProject(pid) => {
                        Self::canonical_project_slug(&live_cfg, *pid)
                    }
                    _ => None,
                };
                let Some(view) = build_scoped_bot_harness_config_view(
                    &live_cfg,
                    &bot_slug,
                    bot_id,
                    policy.policy_generation,
                    scope,
                    profile_id,
                    project_slug.as_deref(),
                ) else {
                    return Err(map_err(ErrorCode::NotFound, "bot not found in live config"));
                };
                if let Some(ref mut ledger) = *self.audit.lock().await {
                    let _ = ledger.record(
                        policy.policy_generation,
                        ctx.principal_uuid,
                        "bot_harness_config.read",
                        &bot_slug,
                        true,
                        "authorized",
                    );
                }
                Ok((SomadResponse::BotHarnessConfig { config: view }, Vec::new()))
            }
            SomadRequest::SetBotHarnessConfig {
                command_id,
                bot_id,
                ref scope,
                profile_id,
                expected_policy_generation,
                ref profile,
                clear_profile,
                ref harness,
                clear_harness,
                clear_override,
                ref provider,
            } => {
                let full_digest =
                    crate::fs_util::sha256_hex(&serde_json::to_vec(&req).unwrap_or_default());
                let _reload_guard = self.policy_reload_lock.lock().await;
                let (policy_snapshot, current_cfg) = {
                    let p = self.policy.read().await.clone();
                    let c = self.live_config.read().await.clone();
                    (p, c)
                };
                let Some(bot_slug) = policy_snapshot.bots_by_id.get(&bot_id.as_uuid()).cloned()
                else {
                    return Err(map_err(ErrorCode::NotFound, "bot not found"));
                };
                if let Err(reason) = authorize_bot_harness_admin(
                    &policy_snapshot,
                    self.owner.as_ref(),
                    ctx,
                    &bot_slug,
                ) {
                    if let Some(ref mut ledger) = *self.audit.lock().await {
                        let _ = ledger.record(
                            policy_snapshot.policy_generation,
                            ctx.principal_uuid,
                            "bot_harness_config.write",
                            &bot_slug,
                            false,
                            reason,
                        );
                    }
                    return Err(map_err(ErrorCode::Forbidden, reason));
                }
                if (clear_profile && profile.is_some()) || (clear_harness && harness.is_some()) {
                    return Err(map_err(
                        ErrorCode::Malformed,
                        "contradictory clear_* flag and value in SetBotHarnessConfig",
                    ));
                }

                let invites = self.invites.lock().await;
                if invites.has_command_key(ctx.principal_uuid, command_id)
                    || invites.has_command_key(policy_snapshot.host_id, command_id)
                {
                    return Err(map_err(
                        ErrorCode::CommandIdTaken,
                        "command_id already used by an invite command",
                    ));
                }
                if let Some(cached) = self
                    .store
                    .read()
                    .await
                    .check_command(ctx.principal_uuid, command_id, &full_digest)
                    .map_err(|c| map_err(c, "command id check failed"))?
                {
                    return Ok((cached, Vec::new()));
                }

                let current_gen = policy_snapshot.policy_generation;
                if let Some(expected) = expected_policy_generation
                    && expected != current_gen
                {
                    return Err(map_err(
                        ErrorCode::RevisionConflict,
                        &format!("expected policy_generation {expected}, current is {current_gen}"),
                    ));
                }

                let mut candidate = current_cfg;
                let project_slug = match scope {
                    synapse::somad::BotHarnessScope::InternalRoutingProject(pid) => {
                        candidate.projects.iter().find_map(|(s, p)| {
                            let resolved = p.id.unwrap_or_else(|| {
                                Uuid::new_v5(&candidate.host.id, format!("proj:{s}").as_bytes())
                            });
                            (resolved == pid.as_uuid()).then_some(s.clone())
                        })
                    }
                    _ => None,
                };
                let active_profile_slug = profile_id
                    .and_then(|pid| {
                        candidate.profiles.iter().find_map(|(s, p)| {
                            let id = p.id.unwrap_or_else(|| {
                                crate::config::derive_profile_id(candidate.host.id, s)
                            });
                            (id == pid).then_some(s.clone())
                        })
                    })
                    .or_else(|| {
                        candidate
                            .bots
                            .get(&bot_slug)
                            .and_then(|b| b.profile.clone())
                    });
                match scope {
                    synapse::somad::BotHarnessScope::MainChat => {
                        let Some(bot_cfg) = candidate.bots.get_mut(&bot_slug) else {
                            return Err(map_err(
                                ErrorCode::NotFound,
                                "bot not found in live config",
                            ));
                        };
                        if clear_profile {
                            bot_cfg.profile = None;
                        } else if let Some(prof_name) = profile {
                            bot_cfg.profile = Some(prof_name.clone());
                        }
                        if clear_harness {
                            bot_cfg.harness = None;
                        } else if let Some(harness_name) = harness {
                            bot_cfg.harness = Some(crate::config::BotHarnessSelection::Name(
                                harness_name.clone(),
                            ));
                        }
                        if clear_override {
                            bot_cfg.provider = None;
                        } else {
                            bot_cfg.provider =
                                provider
                                    .as_ref()
                                    .map(|p| crate::config::ProviderOverrideConfig {
                                        command: p.command.clone(),
                                        args: p.args.clone(),
                                        model: if p.clear_model { None } else { p.model.clone() },
                                        env: p.env.clone(),
                                    });
                        }
                    }
                    synapse::somad::BotHarnessScope::InternalRoutingDefault => {
                        let Some(bot_cfg) = candidate.bots.get_mut(&bot_slug) else {
                            return Err(map_err(
                                ErrorCode::NotFound,
                                "bot not found in live config",
                            ));
                        };
                        if clear_override {
                            bot_cfg.internal_routing_provider = None;
                        } else {
                            let entry = bot_cfg.internal_routing_provider.get_or_insert_with(
                                crate::config::ScopedHarnessOverrideConfig::default,
                            );
                            if clear_harness {
                                entry.harness = None;
                            } else if let Some(h) = harness {
                                entry.harness = Some(h.clone());
                            }
                            if let Some(p) = provider {
                                if p.clear_model {
                                    entry.model = None;
                                } else if p.model.is_some() {
                                    entry.model.clone_from(&p.model);
                                }
                                entry.provider = Some(crate::config::ProviderOverrideConfig {
                                    command: p.command.clone(),
                                    args: p.args.clone(),
                                    model: if p.clear_model { None } else { p.model.clone() },
                                    env: p.env.clone(),
                                });
                            }
                        }
                    }
                    synapse::somad::BotHarnessScope::InternalRoutingProject(_) => {
                        let Some(ps) = active_profile_slug.as_deref() else {
                            return Err(map_err(
                                ErrorCode::Malformed,
                                "profile_id required for internal_routing_project scope",
                            ));
                        };
                        let Some(proj) = project_slug.as_deref() else {
                            return Err(map_err(
                                ErrorCode::NotFound,
                                "project not found for internal_routing_project scope",
                            ));
                        };
                        let Some(prof_cfg) = candidate.profiles.get_mut(ps) else {
                            return Err(map_err(ErrorCode::NotFound, "profile not found"));
                        };
                        if clear_override {
                            if let Some(bc) = prof_cfg.bots.get_mut(&bot_slug) {
                                bc.internal_routing_projects.remove(proj);
                            }
                        } else {
                            let bc = prof_cfg.bots.entry(bot_slug.clone()).or_default();
                            let entry = bc
                                .internal_routing_projects
                                .entry(proj.to_owned())
                                .or_default();
                            if clear_harness {
                                entry.harness = None;
                            } else if let Some(h) = harness {
                                entry.harness = Some(h.clone());
                            }
                            if let Some(p) = provider {
                                if p.clear_model {
                                    entry.model = None;
                                } else if p.model.is_some() {
                                    entry.model.clone_from(&p.model);
                                }
                                entry.provider = Some(crate::config::ProviderOverrideConfig {
                                    command: p.command.clone(),
                                    args: p.args.clone(),
                                    model: if p.clear_model { None } else { p.model.clone() },
                                    env: p.env.clone(),
                                });
                            }
                        }
                    }
                }

                let rendered = crate::config::serialize_config_toml(&candidate)
                    .map_err(|e| map_err(ErrorCode::Malformed, &e.to_string()))?;
                let parsed = crate::config::parse_config(&rendered)
                    .map_err(|e| map_err(ErrorCode::Malformed, &e.to_string()))?;
                let _validated = crate::config::validate_and_expand(&parsed, self.owner.as_ref())
                    .map_err(|e| map_err(ErrorCode::Malformed, &e.to_string()))?;
                // Compile before bumping epoch or touching disk.
                let _check_policy =
                    CompiledPolicy::compile(&parsed, self.owner.as_ref(), current_gen)
                        .map_err(|e| map_err(ErrorCode::Malformed, &e.to_string()))?;

                let new_gen = {
                    let mut guard = self.epoch_store.lock().await;
                    guard.bump().map_err(|e| {
                        map_err(ErrorCode::Internal, &format!("epoch bump failed: {e}"))
                    })?
                };
                let new_policy = Arc::new(
                    CompiledPolicy::compile(&parsed, self.owner.as_ref(), new_gen)
                        .map_err(|e| map_err(ErrorCode::Internal, &e.to_string()))?,
                );
                if let Some(parent) = self
                    .config_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    && !parent.exists()
                {
                    ensure_private_dir(parent)
                        .map_err(|e| map_err(ErrorCode::Internal, &e.to_string()))?;
                }
                crate::fs_util::write_private_atomic(&self.config_path, rendered.as_bytes())
                    .map_err(|e| {
                        map_err(ErrorCode::Internal, &format!("config write failed: {e}"))
                    })?;

                *self.live_config.write().await = parsed.clone();
                *self.policy.write().await = new_policy.clone();

                let view = build_scoped_bot_harness_config_view(
                    &parsed,
                    &bot_slug,
                    bot_id,
                    new_gen,
                    scope.clone(),
                    profile_id,
                    project_slug.as_deref(),
                )
                .ok_or_else(|| map_err(ErrorCode::Internal, "missing updated bot config"))?;
                let resp = SomadResponse::BotHarnessConfig {
                    config: view.clone(),
                };
                let mut store = self.store.write().await;
                let origin = EventStore::local_human_origin(
                    &new_policy.daemon_name,
                    &ctx.principal_id,
                    ctx.principal_uuid,
                );
                let summary = format!(
                    "bot={bot_slug} kind={:?} cmd={:?} env_keys={:?} gen={new_gen}",
                    view.effective_kind,
                    view.effective_provider.command,
                    view.effective_provider.env_keys
                );
                let _ = store.append_activity(origin, "bot.harness_config.updated", summary);
                let _ =
                    store.record_command(ctx.principal_uuid, command_id, full_digest, resp.clone());
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);
                drop(invites);
                if let Some(ref mut ledger) = *self.audit.lock().await {
                    let _ = ledger.record(
                        new_gen,
                        ctx.principal_uuid,
                        "bot_harness_config.write",
                        &bot_slug,
                        true,
                        "updated",
                    );
                }
                Ok((resp, Vec::new()))
            }
            SomadRequest::EngramDocGateway(gw_req) => {
                let (req_workspace_id, req_profile_id) = match &gw_req {
                    synapse::somad::EngramDocGatewayRequest::ListMounts => (None, None),
                    synapse::somad::EngramDocGatewayRequest::GetDoc {
                        workspace_id,
                        profile_id,
                        ..
                    }
                    | synapse::somad::EngramDocGatewayRequest::ListDocs {
                        workspace_id,
                        profile_id,
                        ..
                    }
                    | synapse::somad::EngramDocGatewayRequest::SearchDocs {
                        workspace_id,
                        profile_id,
                        ..
                    } => (*workspace_id, *profile_id),
                };
                let (auth_ctx, _active_taint) = if let Some(bot_slug) = &ctx.scoped_bot {
                    let bot_id = policy
                        .bots_by_slug
                        .get(bot_slug.as_str())
                        .map(|b| b.id)
                        .ok_or_else(|| map_err(ErrorCode::Forbidden, "unknown scoped bot"))?;
                    let active = self
                        .active_bot_turns
                        .lock()
                        .await
                        .get(&bot_id)
                        .and_then(|v| v.last().cloned())
                        .ok_or_else(|| {
                            map_err(
                                ErrorCode::Forbidden,
                                "scoped bot has no active turn for EngramDocGateway",
                            )
                        })?;
                    (
                        AuthContext {
                            actor: AuthPrincipal::local_bot(policy.host_id, bot_id),
                            delegators: active.delegators,
                            channel_viewers: active.viewers,
                            workspace_id: active.workspace_id.or(req_workspace_id),
                            profile_id: req_profile_id,
                            peer_ceiling: None,
                            hops: 0,
                            worker_depth: 0,
                            workers_spawned: 0,
                            active_handoff_ancestors: vec![bot_id],
                            policy_generation: policy.policy_generation,
                        },
                        Some(active.taint),
                    )
                } else {
                    let caller = AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid);
                    let viewers = [caller].into_iter().collect();
                    (
                        AuthContext {
                            actor: caller,
                            delegators: vec![caller],
                            channel_viewers: viewers,
                            workspace_id: req_workspace_id,
                            profile_id: req_profile_id,
                            peer_ceiling: None,
                            hops: 0,
                            worker_depth: 0,
                            workers_spawned: 0,
                            active_handoff_ancestors: Vec::new(),
                            policy_generation: policy.policy_generation,
                        },
                        None,
                    )
                };
                let mut all_vaults: Vec<String> = policy
                    .vault_grants
                    .iter()
                    .flat_map(|(_, vs, _)| vs.iter().cloned())
                    .collect();
                all_vaults.sort();
                all_vaults.dedup();
                let eff_vault_perms =
                    crate::authz::evaluate_effective_vault_scope(&policy, &auth_ctx, &all_vaults);
                let assertion = self.signing_key.mint_assertion(
                    HostId::from_uuid(policy.host_id),
                    Uuid::now_v7(),
                    &auth_ctx,
                    eff_vault_perms,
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

            SomadRequest::CreateInvite {
                command_id,
                alias_hint,
                endpoint,
                preapproved_circles,
                preapproved_grants,
                default_space_hint,
                expires_at,
                bound_invitee,
            } => {
                if !synapse::visibility::can_perform_operator_action(
                    ctx.trust,
                    &ctx.role,
                    synapse::visibility::PrivilegedOperatorAction::InviteManage,
                ) {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "invite management requires local unix owner operator",
                    ));
                }
                let digest = crate::fs_util::sha256_hex(
                    format!(
                        "create_invite:{alias_hint:?}:{endpoint}:{preapproved_circles:?}:{preapproved_grants:?}:{default_space_hint:?}:{expires_at:?}:{bound_invitee:?}"
                    )
                    .as_bytes(),
                );
                let (rec, spt_secret) = {
                    let mut invites = self.invites.lock().await;
                    if self
                        .store
                        .read()
                        .await
                        .check_command(ctx.principal_uuid, command_id, &digest)
                        .map_err(|c| map_err(c, "command_id conflict on CreateInvite"))?
                        .is_some()
                    {
                        return Err(map_err(
                            ErrorCode::CommandIdTaken,
                            "command_id already used by another command",
                        ));
                    }
                    if invites
                        .get_receipt(HostId::from_uuid(policy.host_id), command_id)
                        .is_some()
                    {
                        return Err(map_err(
                            ErrorCode::CommandIdTaken,
                            "command_id already used by AcceptInvite",
                        ));
                    }
                    match invites.check_create_command(ctx.principal_uuid, command_id, &digest) {
                        Ok(Some(existing)) => {
                            return Ok((
                                SomadResponse::InviteCreated {
                                    invite_id: existing.invite_id,
                                    invite_token: String::new(),
                                    expires_at: existing.expires_at,
                                    policy_generation: existing.policy_generation,
                                },
                                Vec::new(),
                            ));
                        }
                        Err(code) => {
                            return Err(map_err(code, "command_id conflict on CreateInvite"));
                        }
                        Ok(None) => {}
                    }
                    invites
                        .create_with_command(
                            ctx.principal_uuid,
                            command_id,
                            digest,
                            policy.policy_generation,
                            alias_hint,
                            endpoint,
                            preapproved_circles,
                            preapproved_grants,
                            default_space_hint,
                            expires_at.clone(),
                            bound_invitee,
                        )
                        .map_err(|_e| map_err(ErrorCode::Internal, "persist invite failed"))?
                };
                let token_payload = serde_json::json!({
                    "invite_id": rec.invite_id,
                    "host_id": policy.host_id,
                    "daemon_name": self.config.host.name,
                    "endpoint": rec.endpoint,
                    "tls_spki_sha256": self.tls_identity.spki_sha256_hex(),
                    "ed25519_pubkey_sha256": self.signing_key.pubkey_sha256_hex(),
                    "secret": spt_secret,
                });
                let invite_token = crate::fs_util::hex_encode(token_payload.to_string().as_bytes());
                let resp = SomadResponse::InviteCreated {
                    invite_id: rec.invite_id,
                    invite_token,
                    expires_at,
                    policy_generation: policy.policy_generation,
                };
                Ok((resp, Vec::new()))
            }

            SomadRequest::RevokeInvite {
                command_id,
                invite_id,
            } => {
                Box::pin(async {
                    if !synapse::visibility::can_perform_operator_action(
                        ctx.trust,
                        &ctx.role,
                        synapse::visibility::PrivilegedOperatorAction::InviteManage,
                    ) {
                        return Err(map_err(
                            ErrorCode::Forbidden,
                            "invite revocation requires local unix owner operator",
                        ));
                    }
                    let digest =
                        crate::fs_util::sha256_hex(format!("revoke_invite:{invite_id}").as_bytes());
                    let _reload_guard = self.policy_reload_lock.lock().await;
                    let (new_gen, needs_ack, is_new) = {
                        let mut invites = self.invites.lock().await;
                        if self
                            .store
                            .read()
                            .await
                            .check_command(ctx.principal_uuid, command_id, &digest)
                            .map_err(|c| map_err(c, "command_id conflict on RevokeInvite"))?
                            .is_some()
                        {
                            return Err(map_err(
                                ErrorCode::CommandIdTaken,
                                "command_id already used by another command",
                            ));
                        }
                        if invites
                            .get_receipt(HostId::from_uuid(policy.host_id), command_id)
                            .is_some()
                        {
                            return Err(map_err(
                                ErrorCode::CommandIdTaken,
                                "command_id already used by AcceptInvite",
                            ));
                        }
                        match invites.check_revoke_command(ctx.principal_uuid, command_id, &digest)
                        {
                            Ok(Some(existing)) => {
                                if !existing.pending_engram_ack {
                                    return Ok((
                                        SomadResponse::InviteRevoked {
                                            invite_id,
                                            policy_generation: existing.policy_generation,
                                        },
                                        Vec::new(),
                                    ));
                                }
                                (existing.policy_generation, true, false)
                            }
                            Err(code) => {
                                return Err(map_err(code, "command_id conflict on RevokeInvite"));
                            }
                            Ok(None) => {
                                if invites.get(invite_id).is_none() {
                                    return Err(map_err(ErrorCode::NotFound, "invite not found"));
                                }
                                let bumped = {
                                    let mut epoch = self.epoch_store.lock().await;
                                    epoch.bump().map_err(|_e| {
                                        map_err(ErrorCode::Internal, "bump epoch failed")
                                    })?
                                };
                                let pending = !self.engram.is_disabled();
                                invites
                                    .revoke_with_command(
                                        ctx.principal_uuid,
                                        command_id,
                                        digest,
                                        invite_id,
                                        bumped,
                                        pending,
                                    )
                                    .map_err(|_e| {
                                        map_err(ErrorCode::Internal, "revoke invite failed")
                                    })?;
                                (bumped, pending, true)
                            }
                        }
                    };
                    let current_live_gen = self.policy.read().await.policy_generation;
                    let effective_gen = current_live_gen.max(new_gen);
                    if effective_gen > current_live_gen {
                        let live_cfg = self.live_config.read().await.clone();
                        if let Ok(recompiled) =
                            CompiledPolicy::compile(&live_cfg, self.owner.as_ref(), effective_gen)
                        {
                            *self.policy.write().await = Arc::new(recompiled);
                        }
                    }
                    if needs_ack {
                        if !self.engram.is_disabled() {
                            let acked = self
                                .engram
                                .invalidate_policy_generation(
                                    HostId::from_uuid(policy.host_id),
                                    effective_gen,
                                )
                                .await;
                            if !acked {
                                return Err(map_err(
                                    ErrorCode::EngramUnavailable,
                                    "engram failed to acknowledge policy generation bump",
                                ));
                            }
                        }
                        let _ = self
                            .invites
                            .lock()
                            .await
                            .mark_revoke_engram_acked(ctx.principal_uuid, command_id);
                        let _ = self
                            .resync_tx
                            .send((invite_id, ResyncReason::VisibilityRevoked));
                    } else if is_new {
                        let _ = self
                            .resync_tx
                            .send((invite_id, ResyncReason::VisibilityRevoked));
                    }
                    let resp = SomadResponse::InviteRevoked {
                        invite_id,
                        policy_generation: new_gen,
                    };
                    Ok((resp, Vec::new()))
                })
                .await
            }

            SomadRequest::AcceptInvite {
                command_id,
                invite_token,
                target_profile_id,
            } => {
                Box::pin(async {
                    if command_id.as_uuid().get_version_num() == 5 {
                        return Err(map_err(
                            ErrorCode::ReservedCommandId,
                            "client CommandId must be UUIDv4 or UUIDv7",
                        ));
                    }
                    let raw = crate::fs_util::hex_decode(&invite_token).map_err(|_| {
                        map_err(ErrorCode::Malformed, "invalid invite_token encoding")
                    })?;
                    let parsed: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| {
                        map_err(ErrorCode::Malformed, "invalid invite_token payload")
                    })?;
                    let invite_id = parsed
                        .get("invite_id")
                        .and_then(|v| v.as_str())
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .ok_or_else(|| map_err(ErrorCode::Malformed, "missing invite_id"))?;
                    let secret = parsed
                        .get("secret")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| map_err(ErrorCode::Malformed, "missing invite secret"))?;
                    let secret_sha = crate::fs_util::sha256_hex(secret.as_bytes());
                    let host_id = parsed
                        .get("host_id")
                        .and_then(|v| v.as_str())
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .ok_or_else(|| map_err(ErrorCode::Malformed, "missing host_id"))?;
                    let daemon_name_str = parsed
                        .get("daemon_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("peer");
                    let peer_daemon_name = DaemonName::parse(daemon_name_str)
                        .map_err(|_| map_err(ErrorCode::Malformed, "invalid daemon_name"))?;
                    // Hold invite store lock across check + commit so concurrent redemptions
                    // with distinct CommandIds have strictly one winner and cross-store
                    // CommandId checks cannot race with MoveSquadMember.
                    let commit_outcome = {
                        let mut invites = self.invites.lock().await;
                        if self
                            .store
                            .read()
                            .await
                            .check_command(ctx.principal_uuid, command_id, "accept_invite")
                            .map_err(|c| map_err(c, "command_id conflict on AcceptInvite"))?
                            .is_some()
                        {
                            return Err(map_err(
                                ErrorCode::CommandIdTaken,
                                "command_id already used by another command",
                            ));
                        }
                        if invites.has_create_or_revoke_command(ctx.principal_uuid, command_id) {
                            return Err(map_err(
                                ErrorCode::CommandIdTaken,
                                "command_id already used by CreateInvite or RevokeInvite",
                            ));
                        }
                        if let Some(rec) = invites.get(invite_id).cloned() {
                            // Step 1: check dedup receipt before expiry and enforce digest equality.
                            if let Some(receipt) = invites
                                .get_receipt(HostId::from_uuid(policy.host_id), command_id)
                                .cloned()
                            {
                                let expected_digest = crate::fs_util::sha256_hex(
                                    format!("{invite_id}:{host_id}:{target_profile_id:?}")
                                        .as_bytes(),
                                );
                                if receipt.invite_id != invite_id
                                    || !crate::fs_util::constant_time_eq(
                                        receipt.request_digest_sha256.as_bytes(),
                                        expected_digest.as_bytes(),
                                    )
                                {
                                    return Err(map_err(
                                        ErrorCode::CommandIdTaken,
                                        "command_id already committed for a different invite",
                                    ));
                                }
                                drop(invites);
                                let (current_policy_generation, latest_rec) = self
                                    .finish_invite_activation(
                                        id,
                                        policy.host_id,
                                        receipt.sender_host_id,
                                        command_id,
                                        &receipt,
                                    )
                                    .await?;
                                let (status, current_grant_revision, current_authorized_grants) =
                                    match latest_rec.as_ref() {
                                        Some(r) if !r.revoked => (
                                            synapse::somad::InviteEnrollmentStatus::Active,
                                            receipt.receipt_grant_revision.max(2),
                                            vec![r.preapproved_grants.clone()],
                                        ),
                                        _ => (
                                            synapse::somad::InviteEnrollmentStatus::Revoked,
                                            receipt.receipt_grant_revision,
                                            Vec::new(),
                                        ),
                                    };
                                return Ok((
                                    SomadResponse::InviteAccepted {
                                        peer_host_id: HostId::from_uuid(host_id),
                                        peer_daemon_name,
                                        enrollment_id: receipt.enrollment_id,
                                        receipt_status:
                                            synapse::somad::InviteReceiptStatus::Committed,
                                        receipt_grant_revision: receipt.receipt_grant_revision,
                                        committed_at: receipt.committed_at,
                                        current_grant_revision,
                                        current_policy_generation,
                                        status,
                                        current_authorized_grants,
                                        default_space_hint: latest_rec
                                            .and_then(|r| r.default_space_hint),
                                    },
                                    Vec::new(),
                                ));
                            }
                            // Step 2: first-use validation under the same lock.
                            if rec.revoked || rec.consumed {
                                return Err(map_err(
                                    ErrorCode::Forbidden,
                                    "invite already consumed or revoked",
                                ));
                            }
                            if let Some(exp) = &rec.expires_at
                                && crate::fs_util::format_unix_secs(crate::fs_util::now_unix_secs())
                                    >= *exp
                            {
                                return Err(map_err(ErrorCode::ApprovalExpired, "invite expired"));
                            }
                            if !crate::fs_util::constant_time_eq(
                                rec.secret_sha256.as_bytes(),
                                secret_sha.as_bytes(),
                            ) {
                                return Err(map_err(
                                    ErrorCode::InvalidPairingCode,
                                    "invalid invite secret",
                                ));
                            }
                            let enrollment_id = Uuid::now_v7();
                            let committed_at =
                                crate::fs_util::format_unix_secs(crate::fs_util::now_unix_secs());
                            let dedup_id = crate::invites::InviteStore::dedup_id(
                                HostId::from_uuid(policy.host_id),
                                command_id,
                            );
                            let receipt = crate::invites::InviteReceiptRecord {
                                dedup_id,
                                invite_id,
                                sender_host_id: HostId::from_uuid(policy.host_id),
                                sender_ed25519_pubkey_sha256: self.signing_key.pubkey_sha256_hex(),
                                enrollment_id,
                                receipt_grant_revision: 2,
                                committed_at: committed_at.clone(),
                                request_digest_sha256: crate::fs_util::sha256_hex(
                                    format!("{invite_id}:{host_id}:{target_profile_id:?}")
                                        .as_bytes(),
                                ),
                                pending_engram_ack: !self.engram.is_disabled(),
                                pending_epoch_bump: true,
                            };
                            match invites.commit_redemption(invite_id, receipt.clone()) {
                                Ok(()) => Some((receipt, committed_at, rec)),
                                Err(
                                    crate::invites::CommitRedemptionError::AlreadyConsumedOrRevoked,
                                ) => {
                                    return Err(map_err(
                                        ErrorCode::Forbidden,
                                        "invite already consumed or revoked",
                                    ));
                                }
                                Err(crate::invites::CommitRedemptionError::DuplicateCommandId) => {
                                    return Err(map_err(
                                        ErrorCode::CommandIdTaken,
                                        "command_id already committed",
                                    ));
                                }
                                Err(_) => {
                                    return Err(map_err(
                                        ErrorCode::Internal,
                                        "commit invite failed",
                                    ));
                                }
                            }
                        } else {
                            None
                        }
                    };
                    if let Some((receipt, committed_at, _rec)) = commit_outcome {
                        let (new_gen, latest_rec) = self
                            .finish_invite_activation(
                                id,
                                policy.host_id,
                                receipt.sender_host_id,
                                command_id,
                                &receipt,
                            )
                            .await?;
                        let (status, current_authorized_grants) = match latest_rec.as_ref() {
                            Some(r) if !r.revoked => (
                                synapse::somad::InviteEnrollmentStatus::Active,
                                vec![r.preapproved_grants.clone()],
                            ),
                            _ => (synapse::somad::InviteEnrollmentStatus::Revoked, Vec::new()),
                        };
                        return Ok((
                            SomadResponse::InviteAccepted {
                                peer_host_id: HostId::from_uuid(host_id),
                                peer_daemon_name,
                                enrollment_id: receipt.enrollment_id,
                                receipt_status: synapse::somad::InviteReceiptStatus::Committed,
                                receipt_grant_revision: 2,
                                committed_at,
                                current_grant_revision: 2,
                                current_policy_generation: new_gen,
                                status,
                                current_authorized_grants,
                                default_space_hint: latest_rec.and_then(|r| r.default_space_hint),
                            },
                            Vec::new(),
                        ));
                    }
                    Err(map_err(
                        ErrorCode::NotFound,
                        "invite not found or remote peer unreachable",
                    ))
                })
                .await
            }

            SomadRequest::GetInviteReceipt {
                target_host_id,
                invite_token: _,
                invite_id,
                original_command_id,
            } => {
                let sender = target_host_id.unwrap_or_else(|| HostId::from_uuid(policy.host_id));
                let receipt = {
                    let invites = self.invites.lock().await;
                    let Some(receipt) = invites.get_receipt(sender, original_command_id).cloned()
                    else {
                        return Err(map_err(ErrorCode::NotFound, "invite receipt not found"));
                    };
                    if receipt.invite_id != invite_id {
                        return Err(map_err(
                            ErrorCode::CommandIdTaken,
                            "invite_id does not match committed receipt",
                        ));
                    }
                    receipt
                };
                let (current_policy_generation, rec) = self
                    .finish_invite_activation(
                        id,
                        policy.host_id,
                        sender,
                        original_command_id,
                        &receipt,
                    )
                    .await?;
                let live = self.peers.get_by_enrollment(receipt.enrollment_id).await;
                let is_revoked = rec.as_ref().is_none_or(|r| r.revoked);
                let (status, current_grant_revision, current_authorized_grants, daemon_name) =
                    if is_revoked {
                        (
                            synapse::somad::InviteEnrollmentStatus::Revoked,
                            receipt.receipt_grant_revision,
                            Vec::new(),
                            DaemonName::parse(&self.config.host.name)
                                .unwrap_or_else(|_| DaemonName::parse("local").expect("valid")),
                        )
                    } else if let Some(p) = live {
                        (
                            synapse::somad::InviteEnrollmentStatus::Active,
                            p.grant_revision.max(receipt.receipt_grant_revision),
                            rec.as_ref()
                                .map(|r| vec![r.preapproved_grants.clone()])
                                .unwrap_or_default(),
                            DaemonName::parse(&p.daemon_name)
                                .unwrap_or_else(|_| DaemonName::parse("peer").expect("valid")),
                        )
                    } else {
                        (
                            synapse::somad::InviteEnrollmentStatus::Active,
                            receipt.receipt_grant_revision,
                            rec.as_ref()
                                .map(|r| vec![r.preapproved_grants.clone()])
                                .unwrap_or_default(),
                            DaemonName::parse(&self.config.host.name)
                                .unwrap_or_else(|_| DaemonName::parse("local").expect("valid")),
                        )
                    };
                Ok((
                    SomadResponse::InviteAccepted {
                        peer_host_id: HostId::from_uuid(policy.host_id),
                        peer_daemon_name: daemon_name,
                        enrollment_id: receipt.enrollment_id,
                        receipt_status: synapse::somad::InviteReceiptStatus::Committed,
                        receipt_grant_revision: receipt.receipt_grant_revision,
                        committed_at: receipt.committed_at,
                        current_grant_revision,
                        current_policy_generation,
                        status,
                        current_authorized_grants,
                        default_space_hint: rec.and_then(|r| r.default_space_hint),
                    },
                    Vec::new(),
                ))
            }

            SomadRequest::GetCatalog {
                profile_id,
                workspaces_by_host: _,
                include_offline: _,
            } => {
                Box::pin(async {
                    let caller = Self::caller_auth_principal(&policy, ctx);
                    let host_id = HostId::from_uuid(policy.host_id);
                    let live_cfg = self.live_config.read().await.clone();
                    let daemon_name = DaemonName::parse(&live_cfg.host.name)
                        .unwrap_or_else(|_| DaemonName::parse("local").expect("valid"));

                    let mut all_vaults: Vec<String> = policy
                        .vault_grants
                        .iter()
                        .flat_map(|(_, vs, _)| vs.iter().cloned())
                        .collect();
                    all_vaults.sort();
                    all_vaults.dedup();
                    let auth_ctx = AuthContext {
                        actor: caller,
                        delegators: vec![caller],
                        channel_viewers: [caller].into_iter().collect(),
                        workspace_id: None,
                        profile_id,
                        peer_ceiling: None,
                        hops: 0,
                        worker_depth: 0,
                        workers_spawned: 0,
                        active_handoff_ancestors: Vec::new(),
                        policy_generation: policy.policy_generation,
                    };
                    let eff_vault_perms = crate::authz::evaluate_effective_vault_scope(
                        &policy,
                        &auth_ctx,
                        &all_vaults,
                    );
                    let assertion = self.signing_key.mint_assertion(
                        host_id,
                        Uuid::now_v7(),
                        &auth_ctx,
                        eff_vault_perms,
                        Classification::Internal,
                        30,
                        None,
                    );
                    let (engram_status, vaults) = if self.engram.is_disabled() {
                        (synapse::somad::EngramHealthStatus::Disabled, Vec::new())
                    } else {
                        match self.engram.vault_list(assertion).await {
                            Ok((server_id, summaries)) => {
                                let descs = summaries
                                    .into_iter()
                                    .map(|s| synapse::somad::VaultOwnershipDescriptor {
                                        host_id,
                                        engram_server_id: server_id,
                                        vault_id: s.vault_id,
                                        slug: s.slug,
                                        display_name: s.display_name,
                                        vault_kind: s.vault_kind,
                                        mount_id: s.mount_id,
                                        workspace_id: s.workspace_id,
                                        read_only: s.read_only,
                                        indexed: s.indexed,
                                        effective_perms: s.effective_perms,
                                        max_classification: s.max_classification,
                                        write_policy: s.write_policy,
                                        policy_generation: policy.policy_generation,
                                    })
                                    .collect();
                                (synapse::somad::EngramHealthStatus::Online, descs)
                            }
                            Err(_) => (synapse::somad::EngramHealthStatus::Unavailable, Vec::new()),
                        }
                    };

                    let mut hosts = vec![synapse::somad::CatalogHostEntry {
                        host_id,
                        daemon_name,
                        availability: synapse::somad::CatalogAvailability::Online,
                        engram_status,
                        policy_generation: policy.policy_generation,
                    }];
                    let mut evaluated_epochs = BTreeMap::new();
                    evaluated_epochs.insert(host_id, policy.policy_generation);

                    // Include every enrolled peer host even when it contributes zero visible resources.
                    for peer in self.peers.list().await {
                        let phid = HostId::from_uuid(peer.host_id);
                        if phid == host_id {
                            continue;
                        }
                        let pname = DaemonName::parse(&peer.daemon_name)
                            .unwrap_or_else(|_| DaemonName::parse("peer").expect("valid"));
                        hosts.push(synapse::somad::CatalogHostEntry {
                            host_id: phid,
                            daemon_name: pname,
                            availability: synapse::somad::CatalogAvailability::Offline,
                            engram_status: synapse::somad::EngramHealthStatus::Unavailable,
                            policy_generation: peer.grant_revision,
                        });
                        evaluated_epochs.entry(phid).or_insert(peer.grant_revision);
                    }

                    let store = self.store.read().await;
                    let workspaces: Vec<synapse::somad::CatalogWorkspaceEntry> = store
                        .state()
                        .workspaces
                        .values()
                        .filter(|ws| {
                            policy.can_view_workspace(
                                ws.workspace_id,
                                &caller,
                                &auth_ctx.delegators,
                            )
                        })
                        .map(|ws| synapse::somad::CatalogWorkspaceEntry {
                            host_id,
                            workspace_id: ws.workspace_id,
                            slug: ws.slug.clone(),
                            display_name: ws.display_name.clone(),
                            revision: ws.revision,
                        })
                        .collect();

                    // Filter bots pre-emission: omit `None` tier, `private`, and `internal`.
                    let mut visible_bot_ids = BTreeSet::new();
                    let mut bots = Vec::new();
                    for (slug, cbot) in &policy.bots_by_slug {
                        if cbot.contact != synapse::visibility::ContactVisibility::Public {
                            continue;
                        }
                        let tier = policy.grant_tier(&caller, slug).min(cbot.tier_ceiling);
                        let wire_tier = match tier {
                            crate::config::BotCapTier::None => continue,
                            crate::config::BotCapTier::Observe => {
                                synapse::somad::EffectiveBotTierWire::Observe
                            }
                            crate::config::BotCapTier::Chat => {
                                synapse::somad::EffectiveBotTierWire::Chat
                            }
                            crate::config::BotCapTier::Act => {
                                synapse::somad::EffectiveBotTierWire::Act
                            }
                            crate::config::BotCapTier::Approve => {
                                synapse::somad::EffectiveBotTierWire::Approve
                            }
                        };
                        let bid = BotId::from_uuid(cbot.id);
                        visible_bot_ids.insert(bid);
                        let addr =
                            QualifiedAddress::parse(&format!("{slug}@{}", self.config.host.name))
                                .unwrap_or_else(|_| {
                                    QualifiedAddress::parse("bot@local").expect("valid")
                                });
                        let bcfg = live_cfg.bots.get(slug);
                        let bot_role = bcfg.map_or(synapse::somad::BotRoleWire::Worker, |b| {
                            crate::profiles_spaces::bot_role_wire(b.bot_role)
                        });
                        let (workload, waiting_count, in_progress_count) =
                            Self::compute_bot_workload(&store, bid);
                        let max_waiting = if bot_role == synapse::somad::BotRoleWire::Lead {
                            None
                        } else {
                            bcfg.and_then(|b| b.concurrency.and_then(|c| c.max_waiting))
                        };
                        let max_in_progress = if bot_role == synapse::somad::BotRoleWire::Lead {
                            None
                        } else {
                            bcfg.and_then(|b| b.concurrency.and_then(|c| c.max_in_progress))
                        };
                        let resolved_pid = profile_id
                            .unwrap_or_else(|| crate::config::default_profile_id(policy.host_id));
                        let mut space_placements = Vec::new();
                        if let Some((_, prof_cfg)) =
                            crate::profiles_spaces::resolve_profile_by_id(&live_cfg, resolved_pid)
                        {
                            for sp in &prof_cfg.spaces {
                                for p in &sp.placements {
                                    if p.target_host_id == policy.host_id
                                        && p.bot_id == Some(cbot.id)
                                    {
                                        space_placements.push(synapse::somad::SpacePlacementHint {
                                            profile_id: resolved_pid,
                                            space_id: sp.id,
                                            placement: match p.placement {
                                                crate::config::SpacePlacementKindConfig::TeamFolder => {
                                                    synapse::somad::SpacePlacementKind::TeamFolder
                                                }
                                                crate::config::SpacePlacementKindConfig::Standalone => {
                                                    synapse::somad::SpacePlacementKind::Standalone
                                                }
                                            },
                                            sort_order: p.sort_order,
                                            collapsed_default: p.collapsed_default,
                                        });
                                    }
                                }
                            }
                        }
                        bots.push(synapse::somad::CatalogBotEntry {
                            host_id,
                            bot_id: bid,
                            address: addr,
                            display_name: bcfg
                                .and_then(|b| b.display_name.clone())
                                .unwrap_or_else(|| slug.clone()),
                            visibility: cbot.contact,
                            squad_ids: Vec::new(),
                            space_placements,
                            availability: synapse::somad::CatalogAvailability::Online,
                            workload,
                            bot_role,
                            direct_chat_allowed: bcfg.is_none_or(|b| b.direct_chat_allowed),
                            waiting_count,
                            in_progress_count,
                            max_waiting,
                            max_in_progress,
                            avatar_cue: bcfg
                                .and_then(|b| b.persona.as_ref().and_then(|p| p.avatar_cue.clone())),
                            bio: bcfg.and_then(|b| b.persona.as_ref().and_then(|p| p.bio.clone())),
                            effective_tier: wire_tier,
                            effective_actions: BTreeSet::new(),
                            ask_before: BTreeSet::new(),
                            capabilities: BTreeSet::new(),
                            policy_generation: policy.policy_generation,
                        });
                    }

                    // Filter squads pre-emission: hidden lead => `None`, zero visible members => omit.
                    let mut squads = Vec::new();
                    for sq in store.state().squads.values() {
                        let visible_members: Vec<synapse::somad::HostQualifiedId> = sq
                            .member_bot_ids
                            .iter()
                            .filter(|mid| visible_bot_ids.contains(mid))
                            .map(|mid| synapse::somad::HostQualifiedId {
                                host_id,
                                resource_id: mid.as_uuid(),
                            })
                            .collect();
                        if visible_members.is_empty() {
                            continue;
                        }
                        let visible_lead = sq
                            .leader_bot_id
                            .filter(|lid| visible_bot_ids.contains(lid))
                            .map(|lid| synapse::somad::HostQualifiedId {
                                host_id,
                                resource_id: lid.as_uuid(),
                            });
                        squads.push(synapse::somad::CatalogSquadEntry {
                            host_id,
                            squad_id: sq.squad_id,
                            name: sq.name.clone(),
                            mode: sq.mode,
                            visible_lead_bot_id: visible_lead,
                            visible_member_bot_ids: visible_members,
                            space_placements: Vec::new(),
                            policy_generation: policy.policy_generation,
                        });
                    }
                    for bot in &mut bots {
                        bot.squad_ids = squads
                            .iter()
                            .filter(|sq| {
                                sq.visible_member_bot_ids
                                    .iter()
                                    .any(|m| m.resource_id == bot.bot_id.as_uuid())
                            })
                            .map(|sq| synapse::somad::HostQualifiedId {
                                host_id: sq.host_id,
                                resource_id: sq.squad_id.as_uuid(),
                            })
                            .collect();
                    }

                    let resolved_profile_id = profile_id
                        .unwrap_or_else(|| crate::config::default_profile_id(policy.host_id));
                    let favorites =
                        crate::profiles_spaces::resolve_profile_by_id(&live_cfg, resolved_profile_id)
                            .map(|(_, pcfg)| {
                                crate::profiles_spaces::build_favorites_for_catalog(
                                    &live_cfg,
                                    &policy,
                                    &caller,
                                    resolved_profile_id,
                                    &pcfg,
                                )
                            })
                            .unwrap_or_default();
                    let (layout_revision, mut spaces) = if let Some((_, prof_cfg)) =
                        crate::profiles_spaces::resolve_profile_by_id(
                            &live_cfg,
                            resolved_profile_id,
                        ) {
                        let list: Vec<synapse::somad::CatalogSpaceEntry> = if prof_cfg
                            .spaces
                            .is_empty()
                        {
                            vec![synapse::somad::CatalogSpaceEntry {
                                profile_id: resolved_profile_id,
                                space_id: crate::config::default_space_id(policy.host_id),
                                name: live_cfg.host.name.clone(),
                                cue: "DF".to_owned(),
                                accent_token: None,
                                sort_order: 0,
                                layout_revision: prof_cfg.layout_revision,
                                source_host_ids: vec![host_id],
                                visible_counts: synapse::somad::CatalogCounts {
                                    bots: u32::try_from(bots.len()).unwrap_or(u32::MAX),
                                    squads: u32::try_from(squads.len()).unwrap_or(u32::MAX),
                                    vaults: u32::try_from(vaults.len()).unwrap_or(u32::MAX),
                                },
                            }]
                        } else {
                            prof_cfg
                                .spaces
                                .iter()
                                .map(|s| synapse::somad::CatalogSpaceEntry {
                                    profile_id: resolved_profile_id,
                                    space_id: s.id,
                                    name: s.name.clone(),
                                    cue: s.cue.clone(),
                                    accent_token: s.accent_token.clone(),
                                    sort_order: s.sort_order,
                                    layout_revision: prof_cfg.layout_revision,
                                    source_host_ids: vec![host_id],
                                    visible_counts: synapse::somad::CatalogCounts {
                                        bots: u32::try_from(bots.len()).unwrap_or(u32::MAX),
                                        squads: u32::try_from(squads.len()).unwrap_or(u32::MAX),
                                        vaults: u32::try_from(vaults.len()).unwrap_or(u32::MAX),
                                    },
                                })
                                .collect()
                        };
                        (prof_cfg.layout_revision, list)
                    } else {
                        (
                            0,
                            vec![synapse::somad::CatalogSpaceEntry {
                                profile_id: resolved_profile_id,
                                space_id: crate::config::default_space_id(policy.host_id),
                                name: live_cfg.host.name.clone(),
                                cue: "DF".to_owned(),
                                accent_token: None,
                                sort_order: 0,
                                layout_revision: 0,
                                source_host_ids: vec![host_id],
                                visible_counts: synapse::somad::CatalogCounts {
                                    bots: u32::try_from(bots.len()).unwrap_or(u32::MAX),
                                    squads: u32::try_from(squads.len()).unwrap_or(u32::MAX),
                                    vaults: u32::try_from(vaults.len()).unwrap_or(u32::MAX),
                                },
                            }],
                        )
                    };
                    spaces.sort_by_key(|s| (s.sort_order, s.space_id));

                    let catalog_revision = store.state().high_water;
                    Ok((
                        SomadResponse::Catalog {
                            catalog_revision,
                            profile_id: Some(resolved_profile_id),
                            layout_revision,
                            evaluated_epochs,
                            hosts,
                            workspaces,
                            favorites,
                            spaces,
                            squads,
                            bots,
                            vaults,
                        },
                        Vec::new(),
                    ))
                })
                .await
            }

            SomadRequest::ResolveCatalogEntry {
                query,
                profile_id: _,
            } => {
                let caller = AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid);
                let host_id = HostId::from_uuid(policy.host_id);
                let (slug, target_host) = match query.split_once('@') {
                    Some((s, h)) => (s, Some(h)),
                    None => (query.as_str(), None),
                };
                if let Some(h) = target_host
                    && h != self.config.host.name
                {
                    return Err(map_err(ErrorCode::NotFound, "catalog entry not found"));
                }
                let Some(cbot) = policy.bots_by_slug.get(slug) else {
                    return Err(map_err(ErrorCode::NotFound, "catalog entry not found"));
                };
                if cbot.contact == synapse::visibility::ContactVisibility::Internal {
                    return Err(map_err(ErrorCode::NotFound, "catalog entry not found"));
                }
                let wire_tier = match policy.grant_tier(&caller, slug).min(cbot.tier_ceiling) {
                    crate::config::BotCapTier::None => {
                        return Err(map_err(ErrorCode::NotFound, "catalog entry not found"));
                    }
                    crate::config::BotCapTier::Observe => {
                        synapse::somad::EffectiveBotTierWire::Observe
                    }
                    crate::config::BotCapTier::Chat => synapse::somad::EffectiveBotTierWire::Chat,
                    crate::config::BotCapTier::Act => synapse::somad::EffectiveBotTierWire::Act,
                    crate::config::BotCapTier::Approve => {
                        synapse::somad::EffectiveBotTierWire::Approve
                    }
                };
                let mut evaluated_epochs = BTreeMap::new();
                evaluated_epochs.insert(host_id, policy.policy_generation);
                let addr = QualifiedAddress::parse(&format!("{slug}@{}", self.config.host.name))
                    .unwrap_or_else(|_| QualifiedAddress::parse("bot@local").expect("valid"));
                let live_cfg = self.live_config.read().await.clone();
                let bcfg = live_cfg.bots.get(slug);
                let bot_role = bcfg.map_or(synapse::somad::BotRoleWire::Worker, |b| {
                    crate::profiles_spaces::bot_role_wire(b.bot_role)
                });
                let direct_chat_allowed = bcfg.is_none_or(|b| b.direct_chat_allowed);
                let max_waiting = if bot_role == synapse::somad::BotRoleWire::Lead {
                    None
                } else {
                    bcfg.and_then(|b| b.concurrency.and_then(|c| c.max_waiting))
                };
                let max_in_progress = if bot_role == synapse::somad::BotRoleWire::Lead {
                    None
                } else {
                    bcfg.and_then(|b| b.concurrency.and_then(|c| c.max_in_progress))
                };
                let resolved_bid = BotId::from_uuid(cbot.id);
                let (workload, waiting_count, in_progress_count) = {
                    let store = self.store.read().await;
                    Self::compute_bot_workload(&store, resolved_bid)
                };
                Ok((
                    SomadResponse::CatalogEntry {
                        evaluated_epochs,
                        bot: synapse::somad::CatalogBotEntry {
                            host_id,
                            bot_id: resolved_bid,
                            address: addr,
                            display_name: bcfg
                                .and_then(|b| b.display_name.clone())
                                .unwrap_or_else(|| slug.to_owned()),
                            visibility: cbot.contact,
                            squad_ids: Vec::new(),
                            space_placements: Vec::new(),
                            availability: synapse::somad::CatalogAvailability::Online,
                            workload,
                            bot_role,
                            direct_chat_allowed,
                            waiting_count,
                            in_progress_count,
                            max_waiting,
                            max_in_progress,
                            avatar_cue: bcfg.and_then(|b| {
                                b.persona.as_ref().and_then(|p| p.avatar_cue.clone())
                            }),
                            bio: bcfg.and_then(|b| b.persona.as_ref().and_then(|p| p.bio.clone())),
                            effective_tier: wire_tier,
                            effective_actions: BTreeSet::new(),
                            ask_before: BTreeSet::new(),
                            capabilities: BTreeSet::new(),
                            policy_generation: policy.policy_generation,
                        },
                    },
                    Vec::new(),
                ))
            }

            SomadRequest::ListVaults {
                profile_id,
                workspaces_by_host: _,
            } => {
                let caller = Self::caller_auth_principal(&policy, ctx);
                let host_id = HostId::from_uuid(policy.host_id);
                let mut all_vaults: Vec<String> = policy
                    .vault_grants
                    .iter()
                    .flat_map(|(_, vs, _)| vs.iter().cloned())
                    .collect();
                all_vaults.sort();
                all_vaults.dedup();
                let auth_ctx = AuthContext {
                    actor: caller,
                    delegators: vec![caller],
                    channel_viewers: [caller].into_iter().collect(),
                    workspace_id: None,
                    profile_id,
                    peer_ceiling: None,
                    hops: 0,
                    worker_depth: 0,
                    workers_spawned: 0,
                    active_handoff_ancestors: Vec::new(),
                    policy_generation: policy.policy_generation,
                };
                let eff_vault_perms =
                    crate::authz::evaluate_effective_vault_scope(&policy, &auth_ctx, &all_vaults);
                let assertion = self.signing_key.mint_assertion(
                    host_id,
                    Uuid::now_v7(),
                    &auth_ctx,
                    eff_vault_perms,
                    Classification::Internal,
                    30,
                    None,
                );
                let mut evaluated_epochs = BTreeMap::new();
                evaluated_epochs.insert(host_id, policy.policy_generation);
                let vaults = match self.engram.vault_list(assertion).await {
                    Ok((server_id, summaries)) => summaries
                        .into_iter()
                        .map(|s| synapse::somad::VaultOwnershipDescriptor {
                            host_id,
                            engram_server_id: server_id,
                            vault_id: s.vault_id,
                            slug: s.slug,
                            display_name: s.display_name,
                            vault_kind: s.vault_kind,
                            mount_id: s.mount_id,
                            workspace_id: s.workspace_id,
                            read_only: s.read_only,
                            indexed: s.indexed,
                            effective_perms: s.effective_perms,
                            max_classification: s.max_classification,
                            write_policy: s.write_policy,
                            policy_generation: policy.policy_generation,
                        })
                        .collect(),
                    Err(code) => {
                        return Err(map_err(code, "engram vault list unavailable or refused"));
                    }
                };
                Ok((
                    SomadResponse::Vaults {
                        evaluated_epochs,
                        vaults,
                    },
                    Vec::new(),
                ))
            }

            SomadRequest::MoveSquadMember {
                command_id,
                bot_id,
                from_squad_id,
                to_squad_id,
            } => {
                if !synapse::visibility::can_perform_operator_action(
                    ctx.trust,
                    &ctx.role,
                    synapse::visibility::PrivilegedOperatorAction::InviteManage,
                ) {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "moving squad members requires local unix owner operator",
                    ));
                }
                if policy.bot_by_id(bot_id).is_none() {
                    return Err(map_err(ErrorCode::NotFound, "bot not found"));
                }
                let digest = crate::fs_util::sha256_hex(
                    format!("move_squad:{bot_id}:{from_squad_id:?}:{to_squad_id:?}").as_bytes(),
                );
                let host_id = HostId::from_uuid(policy.host_id);
                let caller = AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid);
                let visible_bot_ids: BTreeSet<BotId> = policy
                    .bots_by_slug
                    .iter()
                    .filter(|(slug, cbot)| {
                        cbot.contact == synapse::visibility::ContactVisibility::Public
                            && policy.grant_tier(&caller, slug).min(cbot.tier_ceiling)
                                != crate::config::BotCapTier::None
                    })
                    .map(|(_, cbot)| BotId::from_uuid(cbot.id))
                    .collect();
                let (updated_records, mut removed_squad_ids, last_seq, all_squads) = {
                    let invites = self.invites.lock().await;
                    if invites.has_command_key(ctx.principal_uuid, command_id)
                        || invites.has_command_key(policy.host_id, command_id)
                    {
                        return Err(map_err(
                            ErrorCode::CommandIdTaken,
                            "command_id already used by an invite command",
                        ));
                    }
                    let mut store = self.store.write().await;
                    if let Some(cached) = store
                        .check_command(ctx.principal_uuid, command_id, &digest)
                        .map_err(|c| map_err(c, "command_id conflict on MoveSquadMember"))?
                    {
                        return Ok((cached, Vec::new()));
                    }
                    store
                        .move_squad_member(
                            host_id,
                            bot_id,
                            from_squad_id,
                            to_squad_id,
                            Some((ctx.principal_uuid, command_id, digest)),
                        )
                        .map_err(|c| map_err(c, "squad move failed"))?
                };
                let mut updated_squads = Vec::new();
                for sq in updated_records {
                    let members: Vec<synapse::somad::HostQualifiedId> = sq
                        .member_bot_ids
                        .iter()
                        .filter(|mid| visible_bot_ids.contains(mid))
                        .map(|mid| synapse::somad::HostQualifiedId {
                            host_id,
                            resource_id: mid.as_uuid(),
                        })
                        .collect();
                    if members.is_empty() {
                        let qid = synapse::somad::HostQualifiedId {
                            host_id,
                            resource_id: sq.squad_id.as_uuid(),
                        };
                        if !removed_squad_ids.contains(&qid) {
                            removed_squad_ids.push(qid);
                        }
                        continue;
                    }
                    let lead = sq
                        .leader_bot_id
                        .filter(|lid| visible_bot_ids.contains(lid))
                        .map(|lid| synapse::somad::HostQualifiedId {
                            host_id,
                            resource_id: lid.as_uuid(),
                        });
                    updated_squads.push(synapse::somad::CatalogSquadEntry {
                        host_id,
                        squad_id: sq.squad_id,
                        name: sq.name,
                        mode: sq.mode,
                        visible_lead_bot_id: lead,
                        visible_member_bot_ids: members,
                        space_placements: Vec::new(),
                        policy_generation: policy.policy_generation,
                    });
                }
                let resp = SomadResponse::Squads { squads: all_squads };
                if from_squad_id != to_squad_id {
                    let _ = self.events_tx.send(BroadcastEvent {
                        sequence: last_seq,
                        target_hint: crate::store::EventTargetHint::Catalog,
                        event: synapse::somad::SomadEvent::TeamMoved {
                            host_id,
                            policy_generation: policy.policy_generation,
                            bot: None,
                            updated_squads,
                            removed_squad_ids,
                        },
                        peer_tainted: false,
                        inbox_principal: None,
                    });
                }
                Ok((resp, Vec::new()))
            }
            SomadRequest::EngramTerminologyGateway(gw_req) => {
                let gw_req = Box::new(gw_req);
                if !ctx
                    .capabilities
                    .contains(&Capability::EngramTerminologyGateway)
                {
                    return Err(map_err(
                        ErrorCode::UnsupportedCapability,
                        "engram_terminology_gateway capability not negotiated",
                    ));
                }
                let is_write = matches!(
                    *gw_req,
                    synapse::somad::EngramTerminologyGatewayRequest::UpsertTerm { .. }
                );
                if is_write && ctx.role == ConnectionRole::Observer {
                    return Err(map_err(
                        ErrorCode::Forbidden,
                        "observer role cannot mutate terminology",
                    ));
                }
                let req_profile_id = match gw_req.as_ref() {
                    synapse::somad::EngramTerminologyGatewayRequest::LookupTerm {
                        profile_id,
                        ..
                    }
                    | synapse::somad::EngramTerminologyGatewayRequest::ListTerminology {
                        profile_id,
                        ..
                    }
                    | synapse::somad::EngramTerminologyGatewayRequest::UpsertTerm {
                        profile_id,
                        ..
                    } => *profile_id,
                };
                let req_workspace_id = match gw_req.as_ref() {
                    synapse::somad::EngramTerminologyGatewayRequest::LookupTerm {
                        workspace_id,
                        ..
                    }
                    | synapse::somad::EngramTerminologyGatewayRequest::ListTerminology {
                        workspace_id,
                        ..
                    } => *workspace_id,
                    synapse::somad::EngramTerminologyGatewayRequest::UpsertTerm {
                        vault_id,
                        ..
                    } => {
                        let resolver = crate::engram_bridge::VaultIdResolver::new(
                            policy.host_id,
                            self.config.engram.vault_ids.clone(),
                            None,
                        );
                        self.config
                            .workspaces
                            .iter()
                            .find_map(|(slug, ws)| {
                                let ws_vault_id = resolver.resolve(&format!("vault:ws-{slug}"));
                                if ws_vault_id == *vault_id {
                                    Some(WorkspaceId::from_uuid(ws.id.unwrap_or_else(|| {
                                        Uuid::new_v5(
                                            &policy.host_id,
                                            format!("workspace:{slug}").as_bytes(),
                                        )
                                    })))
                                } else {
                                    None
                                }
                            })
                            .or_else(|| {
                                self.config
                                    .engram
                                    .vault_ids
                                    .iter()
                                    .find(|&(_, &vid)| vid == vault_id.as_uuid())
                                    .and_then(|(vref, _)| {
                                        policy.vault_workspaces.get(vref).copied()
                                    })
                            })
                    }
                };
                let approval_att = match gw_req.as_ref() {
                    synapse::somad::EngramTerminologyGatewayRequest::UpsertTerm {
                        vault_id,
                        term_id,
                        base_revision,
                        term,
                        aliases,
                        definition,
                        markdown_body,
                        examples,
                        see_also,
                        case_sensitive,
                        acronym,
                        classification,
                        audience,
                        approval_id: Some(aid),
                        ..
                    } => {
                        let expected_sha = synapse::engram::terminology_upsert_payload_sha256(
                            *vault_id,
                            *term_id,
                            *base_revision,
                            term,
                            aliases.as_deref(),
                            definition,
                            markdown_body.as_deref(),
                            examples.as_deref(),
                            see_also.as_deref(),
                            *case_sensitive,
                            *acronym,
                            *classification,
                            audience.as_ref(),
                        );
                        let store = self.store.read().await;
                        let rec = store.state().approvals.get(aid);
                        let meta = store.state().approval_meta.get(aid);
                        match (rec, meta) {
                            (Some(r), Some(m))
                                if r.state == synapse::somad::ApprovalState::Approved
                                    && m.payload_sha256 == expected_sha =>
                            {
                                let approver = m.approved_by.unwrap_or(ctx.principal_uuid);
                                let approved_at =
                                    m.approved_at.clone().unwrap_or_else(|| {
                                        crate::fs_util::format_unix_secs(
                                            crate::fs_util::now_unix_secs(),
                                        )
                                    });
                                Some(crate::authz::ApprovalAttestation {
                                    approval_id: aid.as_uuid(),
                                    approver_principal_id: approver,
                                    payload_sha256: expected_sha,
                                    approved_at,
                                })
                            }
                            _ => {
                                return Err(map_err(
                                    ErrorCode::Forbidden,
                                    "approval_id missing, unapproved, or payload mismatch",
                                ));
                            }
                        }
                    }
                    _ => None,
                };
                let caller = Self::caller_auth_principal(&policy, ctx);
                let (turn_uuid, viewers, delegators, workspace_id, taint) = if ctx
                    .scoped_bot
                    .is_some()
                {
                    let active = {
                        let guard = self.active_bot_turns.lock().await;
                        match guard.get(&ctx.principal_uuid).map(Vec::as_slice) {
                            Some([only]) => only.clone(),
                            Some(many) if many.len() > 1 => {
                                return Err(map_err(
                                    ErrorCode::Forbidden,
                                    "ambiguous active bot turn: multiple concurrent turns active for bot",
                                ));
                            }
                            _ => {
                                return Err(map_err(
                                    ErrorCode::Forbidden,
                                    "scoped bot terminology gateway requires an active turn",
                                ));
                            }
                        }
                    };
                    let delegators = if ctx.delegators.is_empty() {
                        active.delegators
                    } else {
                        ctx.delegators.clone()
                    };
                    (
                        active.turn_id.as_uuid(),
                        active.viewers,
                        delegators,
                        req_workspace_id.or(active.workspace_id),
                        Some(active.taint),
                    )
                } else {
                    (
                        Uuid::now_v7(),
                        [caller].into_iter().collect(),
                        if ctx.delegators.is_empty() {
                            vec![caller]
                        } else {
                            ctx.delegators.clone()
                        },
                        req_workspace_id,
                        None,
                    )
                };
                let auth_ctx = AuthContext {
                    actor: caller,
                    delegators,
                    channel_viewers: viewers,
                    workspace_id,
                    profile_id: req_profile_id,
                    peer_ceiling: None,
                    hops: 0,
                    worker_depth: 0,
                    workers_spawned: 0,
                    active_handoff_ancestors: Vec::new(),
                    policy_generation: policy.policy_generation,
                };
                let vault_perms = crate::authz::evaluate_gateway_vault_scope(&policy, &auth_ctx);
                let max_classification = if let Some(slug) = &ctx.scoped_bot {
                    policy
                        .bot_max_classification
                        .get(slug.as_str())
                        .copied()
                        .unwrap_or(Classification::Restricted)
                } else {
                    policy
                        .principal_max_classification
                        .get(&ctx.principal_uuid)
                        .copied()
                        .unwrap_or(Classification::Restricted)
                };
                let assertion = self.signing_key.mint_assertion_with_taint(
                    HostId::from_uuid(policy.host_id),
                    turn_uuid,
                    &auth_ctx,
                    vault_perms,
                    max_classification,
                    30,
                    taint,
                    approval_att,
                );
                let resp = match self
                    .engram
                    .terminology_gateway_detailed((*gw_req).clone(), assertion)
                    .await
                {
                    Ok(r) => r,
                    Err((ErrorCode::Forbidden, msg))
                        if msg.contains("approval attestation required") =>
                    {
                        if let Some(aid) =
                            Box::pin(self.create_terminology_approval(id, &policy, ctx, &gw_req))
                                .await?
                        {
                            return Err(map_err(
                                ErrorCode::Forbidden,
                                &format!("approval required: {aid}"),
                            ));
                        }
                        return Err(map_err(ErrorCode::Forbidden, &msg));
                    }
                    Err((c, msg)) => return Err(map_err(c, &msg)),
                };
                Ok((resp, Vec::new()))
            }
            _ => Err(map_err(ErrorCode::Malformed, "unhandled request")),
        }
    }

    /// Resolves a `ProjectId` to its canonical `[projects.<slug>]` config key using the
    /// same deterministic ID formula as `GetBotHarnessConfig`.
    pub(crate) fn canonical_project_slug(
        cfg: &crate::config::SomadConfig,
        project_id: synapse::ids::ProjectId,
    ) -> Option<String> {
        cfg.projects.iter().find_map(|(s, p)| {
            let resolved =
                p.id.unwrap_or_else(|| Uuid::new_v5(&cfg.host.id, format!("proj:{s}").as_bytes()));
            (resolved == project_id.as_uuid()).then_some(s.clone())
        })
    }

    /// Computes live `(workload, waiting_count, in_progress_count)` from `EventStore` queues.
    pub(crate) fn compute_bot_workload(
        store: &EventStore,
        bot_id: BotId,
    ) -> (synapse::somad::BotWorkload, u32, u32) {
        let bk = bot_id.to_string();
        let waiting_count = store
            .state()
            .bot_waiting_queue
            .get(&bk)
            .map_or(0, |v| u32::try_from(v.len()).unwrap_or(u32::MAX));
        let in_progress_count = store
            .state()
            .bot_in_progress_queue
            .get(&bk)
            .map_or(0, |v| u32::try_from(v.len()).unwrap_or(u32::MAX));
        let workload = if in_progress_count > 0 {
            synapse::somad::BotWorkload::Working
        } else if waiting_count > 0 {
            synapse::somad::BotWorkload::Queued
        } else {
            synapse::somad::BotWorkload::Idle
        };
        (workload, waiting_count, in_progress_count)
    }

    /// Executes a queued run through the `RunExecutor` seam, appends dense log lines,
    /// finishes the run, and broadcasts all resulting durable events in sequence order.
    pub async fn execute_and_finish_run(
        self: &Arc<Self>,
        run_id: synapse::ids::RunId,
        issue_id: synapse::ids::IssueId,
        bot_id: BotId,
    ) -> Result<synapse::somad::TaskRunRecord, ErrorCode> {
        self.execute_and_finish_run_with_command(run_id, issue_id, bot_id, None)
            .await
    }

    /// Same as [`Self::execute_and_finish_run`], optionally updating `CommandRecorded` atomically.
    pub async fn execute_and_finish_run_with_command(
        self: &Arc<Self>,
        run_id: synapse::ids::RunId,
        issue_id: synapse::ids::IssueId,
        bot_id: BotId,
        command: Option<(Uuid, synapse::ids::CommandId, String)>,
    ) -> Result<synapse::somad::TaskRunRecord, ErrorCode> {
        let caller = self.owner.as_ref().map_or(Uuid::nil(), |o| o.owner_id);
        self.execute_and_finish_run_with_context(
            run_id, issue_id, bot_id, caller, None, false, command,
        )
        .await
    }

    /// Executes a run preserving originating caller, Profile, and routing context.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_and_finish_run_with_context(
        self: &Arc<Self>,
        run_id: synapse::ids::RunId,
        issue_id: synapse::ids::IssueId,
        bot_id: BotId,
        caller_uuid: Uuid,
        profile_id: Option<Uuid>,
        is_internal_routing: bool,
        command: Option<(Uuid, synapse::ids::CommandId, String)>,
    ) -> Result<synapse::somad::TaskRunRecord, ErrorCode> {
        let cancel = CancellationToken::new();
        self.active_runs.lock().await.insert(run_id, cancel.clone());
        self.execute_and_finish_run_inner(
            run_id,
            issue_id,
            bot_id,
            caller_uuid,
            profile_id,
            is_internal_routing,
            command,
            cancel,
        )
        .await
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    async fn execute_and_finish_run_inner(
        self: &Arc<Self>,
        run_id: synapse::ids::RunId,
        issue_id: synapse::ids::IssueId,
        bot_id: BotId,
        caller_uuid: Uuid,
        profile_id: Option<Uuid>,
        is_internal_routing: bool,
        command: Option<(Uuid, synapse::ids::CommandId, String)>,
        cancel: CancellationToken,
    ) -> Result<synapse::somad::TaskRunRecord, ErrorCode> {
        let (policy, live_cfg) = {
            let p = self.policy.read().await.clone();
            let c = self.live_config.read().await.clone();
            (p, c)
        };
        let bot = policy.bot_by_id(bot_id).cloned();
        let bot_slug = bot
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |b| b.slug.clone());
        let (eff_profile_id, proj_slug_hint) = {
            let store = self.store.read().await;
            let issue = store.state().issues.get(&issue_id);
            let pid = profile_id.or_else(|| {
                issue
                    .and_then(|i| i.properties.get("profile_id"))
                    .and_then(|s| Uuid::parse_str(s).ok())
            });
            let pslug = issue.and_then(|i| Self::canonical_project_slug(&live_cfg, i.project_id));
            (pid, pslug)
        };
        let active_profile_slug = eff_profile_id.and_then(|pid| {
            live_cfg
                .profiles
                .iter()
                .find(|(slug, pc)| {
                    pc.id
                        .unwrap_or_else(|| crate::config::derive_profile_id(live_cfg.host.id, slug))
                        == pid
                })
                .map(|(slug, _)| slug.clone())
        });
        let profile = crate::config::resolve_scoped_bot_harness_profile(
            &live_cfg,
            &bot_slug,
            active_profile_slug.as_deref(),
            proj_slug_hint.as_deref(),
            is_internal_routing,
        );

        // Transition `Queued -> Running` durably BEFORE launching any side effects so a
        // crash/restart takes the failure reconciliation path instead of re-running.
        {
            let mut store = self.store.write().await;
            let Some(marked) = store.mark_run_running(run_id)? else {
                self.active_runs.lock().await.remove(&run_id);
                let run = store
                    .state()
                    .runs
                    .get(&run_id)
                    .cloned()
                    .ok_or(ErrorCode::NotFound)?;
                return Ok(run);
            };
            let _ = marked;
            for evt in store.drain_broadcasts() {
                let _ = self.events_tx.send(evt);
            }
        }

        // Start the structured trace journal for every real attempt (Deterministic and external).
        {
            let (proj_id, ws_id) = {
                let store = self.store.read().await;
                let p_id = store.state().issues.get(&issue_id).map(|i| i.project_id);
                let w_id =
                    p_id.and_then(|pid| store.state().projects.get(&pid).map(|p| p.workspace_id));
                (p_id, w_id)
            };
            let dynamic_secrets: Vec<String> = profile
                .env
                .iter()
                .filter(|(k, v)| crate::harness::is_sensitive_env_key(k) && v.len() >= 4)
                .map(|(_, v)| v.clone())
                .collect();
            let provenance = crate::observability::TraceProvenance {
                profile_id: eff_profile_id,
                workspace_id: ws_id,
                project_id: proj_id,
                issue_id: Some(issue_id),
                thread_id: None,
                receipt_id: None,
                bot_id: Some(bot_id),
                delegators: vec![format!("human:{caller_uuid}")],
                viewers: vec![format!("human:{caller_uuid}")],
                source_vaults: BTreeSet::new(),
                peer_tainted: false,
                turn_sequence: None,
            };
            let _ = self
                .trace_journal
                .start_run(run_id, provenance, dynamic_secrets)
                .await;
        }

        // If no external harness is configured, preserve the existing `RunExecutor` seam so
        // deterministic runs behave identically and fast.
        if profile.kind == crate::config::HarnessKindConfig::Deterministic
            && live_cfg.engram.mode != Some(crate::config::EngramMode::Remote)
        {
            if cancel.is_cancelled() {
                self.active_runs.lock().await.remove(&run_id);
                let mut store = self.store.write().await;
                let run = store.finish_run_with_command(
                    run_id,
                    synapse::somad::RunState::Cancelled,
                    command,
                )?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);
                let _ = self
                    .trace_journal
                    .finish_run(run_id, synapse::somad::TraceRunStatus::Cancelled, None)
                    .await;
                self.maybe_spawn_otlp_export(run_id);
                return Ok(run);
            }
            let output = self
                .executor
                .execute_run(run_id, issue_id, bot_id, format!("issue:{issue_id}"))
                .await;
            self.active_runs.lock().await.remove(&run_id);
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
            drop(store);
            let trace_status = if output.succeeded {
                synapse::somad::TraceRunStatus::Succeeded
            } else {
                synapse::somad::TraceRunStatus::Failed
            };
            let coverage_override = self
                .trace_journal
                .get_state(run_id)
                .await
                .filter(|s| s.span_count() == 0)
                .map(|_| synapse::somad::TraceCoverage::Unavailable);
            let _ = self
                .trace_journal
                .finish_run(run_id, trace_status, coverage_override)
                .await;
            self.maybe_spawn_otlp_export(run_id);
            return Ok(run);
        }

        // Gather issue/project context for worktree acquisition and priming.
        let (project_id, workspace_id, exec_mode, resources, base_prompt, existing_binding) = {
            let store = self.store.read().await;
            let Some(issue) = store.state().issues.get(&issue_id) else {
                self.active_runs.lock().await.remove(&run_id);
                return Err(ErrorCode::NotFound);
            };
            let project = store.state().projects.get(&issue.project_id);
            let ws_id = project.map(|p| p.workspace_id);
            let mode = project.map_or(synapse::somad::ExecutionMode::InPlace, |p| p.execution_mode);
            let res = project.map_or_else(Vec::new, |p| p.resources.clone());
            let prompt = format!("{}\n\n{}", issue.title, issue.description);
            let binding = store.get_harness_session(&issue_id.to_string(), bot_id);
            (issue.project_id, ws_id, mode, res, prompt, binding)
        };

        // 1. Serialize same-bot execution BEFORE acquiring the issue workspace lease,
        //    so a cancelled queued run never holds the workspace or calls priming.
        let bot_lock = self.bot_turn_lock(bot_id.as_uuid()).await;
        let _bot_guard = tokio::select! {
            () = cancel.cancelled() => {
                self.active_runs.lock().await.remove(&run_id);
                let mut store = self.store.write().await;
                let run = store.finish_run_with_command(
                    run_id,
                    synapse::somad::RunState::Cancelled,
                    command,
                )?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);
                let _ = self
                    .trace_journal
                    .finish_run(run_id, synapse::somad::TraceRunStatus::Cancelled, None)
                    .await;
                return Ok(run);
            }
            guard = bot_lock.lock() => guard,
        };
        if cancel.is_cancelled() {
            self.active_runs.lock().await.remove(&run_id);
            let mut store = self.store.write().await;
            let run = store.finish_run_with_command(
                run_id,
                synapse::somad::RunState::Cancelled,
                command,
            )?;
            for evt in store.drain_broadcasts() {
                let _ = self.events_tx.send(evt);
            }
            drop(store);
            let _ = self
                .trace_journal
                .finish_run(run_id, synapse::somad::TraceRunStatus::Cancelled, None)
                .await;
            return Ok(run);
        }

        // 2. Acquire isolated worktree / sandbox / in-place lease. Mutex waits are
        //    interruptible by cancel; once Git worktree creation starts, await it to
        //    completion so the post-acquisition check can release any created worktree/branch.
        let issue_id_str = issue_id.to_string();
        let ws = match self
            .worktrees
            .acquire_execution_workspace_with_cancel(
                project_id,
                &issue_id_str,
                bot_id,
                &bot_slug,
                run_id,
                exec_mode,
                &resources,
                Some(&cancel),
            )
            .await
        {
            Ok(Some(w)) => w,
            Ok(None) => {
                self.active_runs.lock().await.remove(&run_id);
                let mut store = self.store.write().await;
                let run = store.finish_run_with_command(
                    run_id,
                    synapse::somad::RunState::Cancelled,
                    command,
                )?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);
                let _ = self
                    .trace_journal
                    .finish_run(run_id, synapse::somad::TraceRunStatus::Cancelled, None)
                    .await;
                return Ok(run);
            }
            Err(err) => {
                self.active_runs.lock().await.remove(&run_id);
                let mut store = self.store.write().await;
                let _ = store.append_run_log(run_id, "stderr", format!("workspace error: {err}"));
                let run = store.finish_run_with_command(
                    run_id,
                    synapse::somad::RunState::Failed,
                    command,
                )?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);
                let _ = self
                    .trace_journal
                    .finish_run(run_id, synapse::somad::TraceRunStatus::Failed, None)
                    .await;
                return Ok(run);
            }
        };
        if cancel.is_cancelled() {
            let _ = self.worktrees.release_workspace(ws, false).await;
            self.active_runs.lock().await.remove(&run_id);
            let mut store = self.store.write().await;
            let run = store.finish_run_with_command(
                run_id,
                synapse::somad::RunState::Cancelled,
                command,
            )?;
            for evt in store.drain_broadcasts() {
                let _ = self.events_tx.send(evt);
            }
            drop(store);
            let _ = self
                .trace_journal
                .finish_run(run_id, synapse::somad::TraceRunStatus::Cancelled, None)
                .await;
            return Ok(run);
        }

        // 3. Evaluate effective scope & early-turn priming.
        let caller = AuthPrincipal::local_human(policy.host_id, caller_uuid);
        let viewers: BTreeSet<AuthPrincipal> = [caller].into_iter().collect();
        let viewer_strs: BTreeSet<String> =
            viewers.iter().map(|p| format!("person:{}", p.id)).collect();
        let auth_ctx = AuthContext {
            actor: AuthPrincipal::local_bot(policy.host_id, bot_id.as_uuid()),
            delegators: vec![caller],
            channel_viewers: viewers.clone(),
            workspace_id,
            profile_id: eff_profile_id,
            peer_ceiling: None,
            hops: 0,
            worker_depth: 0,
            workers_spawned: 0,
            active_handoff_ancestors: vec![bot_id.as_uuid()],
            policy_generation: policy.policy_generation,
        };
        let mut candidate_vaults: Vec<String> = policy
            .vault_grants
            .iter()
            .flat_map(|(_, vs, _)| vs.iter().cloned())
            .collect();
        for b in policy.bots_by_slug.values() {
            for v in b.own_vaults.keys() {
                candidate_vaults.push(v.clone());
            }
        }
        candidate_vaults.sort();
        candidate_vaults.dedup();
        let eff_scope =
            evaluate_effective_scope(&policy, &auth_ctx, &bot_slug, &candidate_vaults, None);
        let turn_id = TurnId::new_v4();
        let prime_input = PrimeTurnInput {
            bot_id,
            bot_slug: bot_slug.clone(),
            turn_id,
            channel_id: Some(issue_id.to_string()),
            event_kind: synapse::engram::priming::PrimeEventKind::Message,
            event_text: base_prompt.clone(),
            subject_ids: Vec::new(),
            channel_viewers: viewers.clone(),
            delegators: vec![caller],
            workspace_id,
            vault_grants: eff_scope.vault_perms.clone(),
            max_classification: {
                let mut mc = policy
                    .bot_max_classification
                    .get(&bot_slug)
                    .copied()
                    .unwrap_or(Classification::Restricted);
                for p in viewers.iter().chain(std::iter::once(&caller)) {
                    if p.kind == crate::config::PrincipalKind::Human
                        && let Some(&pc) = policy.principal_max_classification.get(&p.id)
                    {
                        mc = mc.min(pc);
                    }
                }
                mc
            },
            policy_generation: policy.policy_generation,
            peer_tainted: false,
            timeout_override: None,
            session_or_audience_key: Some(issue_id.to_string()),
            force_no_standing_hash: false,
        };
        let primed = match prime_turn_context(self.engram.as_ref(), prime_input).await {
            Ok(outcome) => outcome,
            Err(sec_err) => {
                // Hard security/protocol error: fail closed without dispatching the harness,
                // preserving any prior edits in a reused worktree.
                let _ = self.worktrees.release_workspace(ws, false).await;
                self.active_runs.lock().await.remove(&run_id);
                let mut store = self.store.write().await;
                let _ = store.append_run_log(
                    run_id,
                    "stderr",
                    format!("engram priming security error (fail-closed): {sec_err}"),
                );
                let run = store.finish_run_with_command(
                    run_id,
                    synapse::somad::RunState::Failed,
                    command,
                )?;
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);
                let _ = self
                    .trace_journal
                    .finish_run(run_id, synapse::somad::TraceRunStatus::Failed, None)
                    .await;
                return Ok(run);
            }
        };

        let (prompt_for_harness, decision_id, allowed_refs, mut taint) = match primed {
            TurnPrimeOutcome::Primed(p) => {
                let mut store = self.store.write().await;
                let _ = store.append_run_log(
                    run_id,
                    "stdout",
                    format!(
                        "engram primed decision={} hash={} items={}/{}/{} left_out={}/{}/{} unchanged={}",
                        p.decision_id,
                        p.context_hash,
                        p.item_counts.0,
                        p.item_counts.1,
                        p.item_counts.2,
                        p.left_out.standing,
                        p.left_out.cued,
                        p.left_out.recent,
                        p.standing_unchanged
                    ),
                );
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);
                let is_peer_tainted = p
                    .taint
                    .sensitive_tags
                    .contains(&synapse::engram::SensitiveTag::PeerTainted);
                if is_peer_tainted || !p.allowed_refs.is_empty() {
                    for vref in p.allowed_refs.keys() {
                        self.trace_journal
                            .record_source(run_id, Some(vref.clone()), None, is_peer_tainted)
                            .await;
                    }
                    if p.allowed_refs.is_empty() && is_peer_tainted {
                        self.trace_journal
                            .record_source(run_id, None, None, true)
                            .await;
                    }
                }
                (
                    p.assembled_prompt,
                    Some(p.decision_id),
                    p.allowed_refs,
                    p.taint,
                )
            }
            TurnPrimeOutcome::Degraded {
                reason,
                elapsed,
                assembled_prompt,
            } => {
                let mut store = self.store.write().await;
                let msg = format!(
                    "engram priming degraded after {}ms: {reason}",
                    elapsed.as_millis()
                );
                let _ = store.append_run_log(run_id, "warn", msg.clone());
                let origin =
                    EventStore::local_bot_origin(&policy.daemon_name, &bot_slug, bot_id.as_uuid());
                let _ = store.append_activity(origin, "engram.prime.degraded", msg);
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                (
                    assembled_prompt,
                    None,
                    BTreeMap::new(),
                    synapse::engram::TaintLabel::default(),
                )
            }
        };

        // INV-TRACKER-UNTRUSTED-TAINT: fold issue and visible comment integrity tiers
        // (plus restricted_source for internal comments) into the turn & write-back taint.
        {
            let store = self.store.read().await;
            let resolved_id = store.resolve_issue_id(issue_id);
            if let Some(issue_rec) = store.state().issues.get(&resolved_id) {
                let authz_base = crate::authz::TaintLabel::new(
                    viewer_strs
                        .iter()
                        .filter_map(|s| Uuid::parse_str(s).ok())
                        .collect(),
                    match taint.integrity_tier {
                        synapse::engram::IntegrityTier::T0Operator => {
                            crate::authz::IntegrityTier::T0Operator
                        }
                        synapse::engram::IntegrityTier::T1VerifiedHuman => {
                            crate::authz::IntegrityTier::T1VerifiedHuman
                        }
                        synapse::engram::IntegrityTier::T2Agent => {
                            crate::authz::IntegrityTier::T2Agent
                        }
                        synapse::engram::IntegrityTier::T3ToolOrDoc => {
                            crate::authz::IntegrityTier::T3ToolOrDoc
                        }
                        synapse::engram::IntegrityTier::T4UntrustedExternal => {
                            crate::authz::IntegrityTier::T4UntrustedExternal
                        }
                    },
                );
                let visible_comments = store
                    .state()
                    .comments
                    .get(&resolved_id)
                    .cloned()
                    .unwrap_or_default();
                let folded =
                    crate::tracker_sync::fold_issue_taint(authz_base, issue_rec, &visible_comments);
                taint.integrity_tier = match folded.integrity_tier {
                    crate::authz::IntegrityTier::T0Operator => {
                        synapse::engram::IntegrityTier::T0Operator
                    }
                    crate::authz::IntegrityTier::T1VerifiedHuman => {
                        synapse::engram::IntegrityTier::T1VerifiedHuman
                    }
                    crate::authz::IntegrityTier::T2Agent => synapse::engram::IntegrityTier::T2Agent,
                    crate::authz::IntegrityTier::T3ToolOrDoc => {
                        synapse::engram::IntegrityTier::T3ToolOrDoc
                    }
                    crate::authz::IntegrityTier::T4UntrustedExternal => {
                        synapse::engram::IntegrityTier::T4UntrustedExternal
                    }
                };
                if folded.restricted_source {
                    taint
                        .sensitive_tags
                        .insert(synapse::engram::SensitiveTag::RestrictedSource);
                }
                if !folded.conf_audience.is_empty() {
                    let narrowed: BTreeSet<String> =
                        folded.conf_audience.iter().map(Uuid::to_string).collect();
                    taint.conf_audience = taint
                        .conf_audience
                        .intersection(&narrowed)
                        .cloned()
                        .collect();
                }
            }
        }

        // 3. Dispatch uniform harness adapter.
        let adapter = adapter_for_profile(&profile);
        let provider_fp = crate::harness::compute_provider_fingerprint(adapter.kind(), &profile);
        let resume_session_id = existing_binding
            .as_ref()
            .filter(|b| {
                b.can_resume(
                    adapter.kind(),
                    &ws.cwd,
                    &viewer_strs,
                    policy.policy_generation,
                    &provider_fp,
                )
            })
            .map(|b| b.external_session_id.clone());

        let req = HarnessTurnRequest {
            run_id,
            issue_id: Some(issue_id),
            thread_id: None,
            bot_id,
            bot_slug: bot_slug.clone(),
            prompt: prompt_for_harness,
            cwd: ws.cwd.clone(),
            profile: profile.clone(),
            effective_tier: eff_scope.tier,
            resume_session_id,
            audience_principals: viewer_strs.clone(),
            policy_generation: policy.policy_generation,
            ask_before: bot
                .as_ref()
                .map_or_else(Vec::new, |b| b.ask_before.iter().cloned().collect()),
        };

        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<HarnessEvent>(128);
        let node_for_events = Arc::clone(self);
        let daemon_name_for_log = policy.daemon_name.clone();
        let bot_slug_for_log = bot_slug.clone();
        let profile_env_for_log = profile.env.clone();
        let log_task = tokio::spawn(async move {
            let mut call_steps: BTreeMap<String, Uuid> = BTreeMap::new();
            while let Some(ev) = ev_rx.recv().await {
                match ev {
                    HarnessEvent::LogLine { stream, text } => {
                        let mut store = node_for_events.store.write().await;
                        let redacted =
                            crate::harness::redact_secrets_with_env(&text, &profile_env_for_log);
                        let _ = store.append_run_log(run_id, &stream, redacted);
                        for evt in store.drain_broadcasts() {
                            let _ = node_for_events.events_tx.send(evt);
                        }
                    }
                    HarnessEvent::ToolActivity {
                        call_id,
                        name,
                        kind,
                        status,
                    } => {
                        let mut store = node_for_events.store.write().await;
                        let line = format!("{call_id} {kind} {name} [{status}]");
                        let redacted =
                            crate::harness::redact_secrets_with_env(&line, &profile_env_for_log);
                        let _ = store.append_run_log(run_id, "tool", redacted);
                        for evt in store.drain_broadcasts() {
                            let _ = node_for_events.events_tx.send(evt);
                        }
                    }
                    HarnessEvent::Usage(usage) => {
                        let mut store = node_for_events.store.write().await;
                        if let Ok(json) = serde_json::to_string(&usage) {
                            let redacted = crate::harness::redact_secrets_with_env(
                                &json,
                                &profile_env_for_log,
                            );
                            let _ = store.append_run_log(run_id, "usage", redacted.clone());
                            let origin = EventStore::local_bot_origin(
                                &daemon_name_for_log,
                                &bot_slug_for_log,
                                bot_id.as_uuid(),
                            );
                            let _ = store.append_activity(origin, "harness.usage", redacted);
                        }
                        for evt in store.drain_broadcasts() {
                            let _ = node_for_events.events_tx.send(evt);
                        }
                        drop(store);
                        // Only emit a fallback Model span when codex/acp did not already emit
                        // an authoritative Option<u64> TraceObservation for `model:usage`.
                        if !call_steps.contains_key("model:usage") {
                            record_fallback_usage(&node_for_events.trace_journal, run_id, &usage)
                                .await;
                        }
                    }
                    HarnessEvent::TraceObservation(obs) => {
                        record_trace_observation(
                            &node_for_events.trace_journal,
                            run_id,
                            &mut call_steps,
                            obs,
                        )
                        .await;
                    }
                    HarnessEvent::SessionEstablished { .. } | HarnessEvent::TextDelta { .. } => {}
                }
            }
        });

        let mediator: Arc<dyn HarnessPermissionMediator> = Arc::new(NodeApprovalMediator {
            node: Arc::clone(self),
            bot_slug: bot_slug.clone(),
            scope_label: format!("issue:{issue_id}"),
            effective_tier: eff_scope.tier,
            permission_mode: effective_permission_mode(profile.permission_mode, eff_scope.tier),
            ask_before: bot
                .as_ref()
                .map_or_else(Vec::new, |b| b.ask_before.iter().cloned().collect()),
            thread_id: None,
            bound_roster_revision: None,
            initiator_principal_id: Some(caller.id),
            require_distinct_approver: false,
            run_id: Some(run_id),
        });

        self.register_active_bot_turn(
            bot_id.as_uuid(),
            ActiveBotTurn {
                turn_id,
                viewers: viewers.clone(),
                delegators: vec![caller],
                workspace_id,
                taint: taint.clone(),
            },
        )
        .await;
        let result =
            dispatch_harness_turn(adapter.as_ref(), req, ev_tx, mediator, cancel.clone()).await;
        self.remove_active_bot_turn(bot_id.as_uuid(), turn_id).await;
        // Drain the event consumer completely before sealing the trace journal so no
        // detached task can append observations after run_end.
        let _ = log_task.await;
        self.active_runs.lock().await.remove(&run_id);

        let (final_state, was_cancelled, reply_text, new_session_id, diag) = match result {
            Ok(outcome) => {
                let st = if outcome.cancelled {
                    synapse::somad::RunState::Cancelled
                } else if outcome.succeeded {
                    synapse::somad::RunState::Succeeded
                } else {
                    synapse::somad::RunState::Failed
                };
                (
                    st,
                    outcome.cancelled,
                    outcome.reply_text,
                    outcome.external_session_id,
                    Some(crate::harness::redact_secrets_with_env(
                        &outcome.exit_reason,
                        &profile.env,
                    )),
                )
            }
            Err(crate::harness::HarnessError::Cancelled) => (
                synapse::somad::RunState::Cancelled,
                true,
                String::new(),
                None,
                None,
            ),
            Err(err) => (
                synapse::somad::RunState::Failed,
                false,
                String::new(),
                None,
                Some(crate::harness::redact_secrets_with_env(
                    &err.to_string(),
                    &profile.env,
                )),
            ),
        };

        // 4. Release worktree per policy and persist session binding + post-turn write-back.
        let report = self.worktrees.release_workspace(ws, was_cancelled).await;
        {
            let mut store = self.store.write().await;
            if let Some(d) = diag
                && final_state == synapse::somad::RunState::Failed
            {
                let _ = store.append_run_log(run_id, "stderr", d.clone());
                let origin =
                    EventStore::local_bot_origin(&policy.daemon_name, &bot_slug, bot_id.as_uuid());
                let _ = store.append_activity(origin, "harness.run.failed", d);
            }
            if report.path.exists() || report.removed {
                let _ = store.append_run_log(
                    run_id,
                    "stdout",
                    format!(
                        "workspace {} branch={:?} head={:?} removed={}",
                        report.path.display(),
                        report.branch,
                        report.head_sha,
                        report.removed
                    ),
                );
            }
            if let Some(sid) = new_session_id
                && final_state == synapse::somad::RunState::Succeeded
                && !was_cancelled
            {
                let _ = store.bind_harness_session(
                    &issue_id.to_string(),
                    bot_id,
                    HarnessSessionBinding {
                        adapter_kind: adapter.kind(),
                        external_session_id: sid,
                        cwd: report.path,
                        audience_principals: viewer_strs,
                        policy_generation: policy.policy_generation,
                        provider_fingerprint: provider_fp,
                    },
                );
            }
            for evt in store.drain_broadcasts() {
                let _ = self.events_tx.send(evt);
            }
        }

        if final_state == synapse::somad::RunState::Succeeded
            && !reply_text.is_empty()
            && !was_cancelled
        {
            let _ = self
                .engram
                .writeback_turn(PostTurnWritebackInput {
                    bot_id,
                    bot_slug,
                    turn_id,
                    channel_id: Some(issue_id.to_string()),
                    workspace_id,
                    channel_viewers: viewers,
                    delegators: vec![caller],
                    policy_generation: policy.policy_generation,
                    max_classification: Classification::Internal,
                    taint,
                    decision_id,
                    allowed_refs,
                    reply_text,
                })
                .await;
        }

        let mut store = self.store.write().await;
        let run = store.finish_run_with_command(run_id, final_state, command)?;
        for evt in store.drain_broadcasts() {
            let _ = self.events_tx.send(evt);
        }
        drop(store);
        let trace_status = match final_state {
            synapse::somad::RunState::Succeeded => synapse::somad::TraceRunStatus::Succeeded,
            synapse::somad::RunState::Cancelled => synapse::somad::TraceRunStatus::Cancelled,
            _ => synapse::somad::TraceRunStatus::Failed,
        };
        let coverage_override = self
            .trace_journal
            .get_state(run_id)
            .await
            .filter(|s| s.span_count() == 0)
            .map(|_| synapse::somad::TraceCoverage::Unavailable);
        let _ = self
            .trace_journal
            .finish_run(run_id, trace_status, coverage_override)
            .await;
        self.maybe_spawn_otlp_export(run_id);
        Ok(run)
    }

    /// Dispatches a non-blocking opt-in OTLP export for a finished run if enabled by
    /// the run's **exact** originating Profile (never falling back to another profile).
    pub(crate) fn maybe_spawn_otlp_export(self: &Arc<Self>, run_id: synapse::ids::RunId) {
        let node = Arc::clone(self);
        tokio::spawn(async move {
            let Some(state) = node.trace_journal.get_state(run_id).await else {
                return;
            };
            let Some(run_profile_id) = state.provenance.profile_id else {
                return;
            };
            let (global_otlp, profile_cfg) = {
                let cfg = node.live_config.read().await;
                if !cfg.observability.otlp.enabled {
                    return;
                }
                let Some(prof) = cfg
                    .profiles
                    .iter()
                    .find(|(slug, p)| {
                        p.id.unwrap_or_else(|| crate::config::derive_profile_id(cfg.host.id, slug))
                            == run_profile_id
                    })
                    .map(|(_, p)| p.clone())
                else {
                    return;
                };
                if !prof.observability.otlp_enabled {
                    return;
                }
                (cfg.observability.otlp.clone(), prof)
            };
            let _ = crate::observability::otlp::export_trace_otlp(
                &global_otlp,
                &profile_cfg,
                &state,
                &[],
            )
            .await;
        });
    }

    /// Executes a serialized bot chat turn for `SendChatMessage`, streaming live credit-gated
    /// `TurnDeltaFrame`s across all subscribed connections and writing back the episode.
    #[allow(clippy::too_many_lines)]
    async fn execute_chat_bot_turn(
        self: &Arc<Self>,
        thread_id: ThreadId,
        bot_id: BotId,
        caller_uuid: Uuid,
        workspace_id: Option<WorkspaceId>,
        prompt_text: String,
        peer_tainted: bool,
    ) {
        let host_id = self.policy.read().await.host_id;
        let caller = AuthPrincipal::local_human(host_id, caller_uuid);
        self.execute_chat_bot_turn_inner(
            thread_id,
            bot_id,
            caller,
            workspace_id,
            prompt_text,
            peer_tainted,
            None,
        )
        .await;
    }

    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        clippy::type_complexity
    )]
    async fn execute_chat_bot_turn_inner(
        self: &Arc<Self>,
        thread_id: ThreadId,
        bot_id: BotId,
        caller: AuthPrincipal,
        workspace_id: Option<WorkspaceId>,
        prompt_text: String,
        peer_tainted: bool,
        pre_registered: Option<(
            TurnId,
            CancellationToken,
            BTreeSet<String>,
            u64,
            Vec<AuthPrincipal>,
        )>,
    ) {
        let (
            pre_turn_id,
            cancel_token,
            admission_aud_opt,
            admission_roster_rev_opt,
            turn_delegators,
        ) = match pre_registered {
            Some((tid, tok, aud, rev, del)) => (Some(tid), tok, Some(aud), Some(rev), del),
            None => (None, CancellationToken::new(), None, None, vec![caller]),
        };
        if cancel_token.is_cancelled() {
            return;
        }
        let lock = {
            let mut map = self.thread_turn_locks.lock().await;
            map.entry(thread_id)
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _turn_guard = lock.lock().await;
        if cancel_token.is_cancelled() {
            return;
        }
        let bot_lock = self.bot_turn_lock(bot_id.as_uuid()).await;
        let _bot_guard = bot_lock.lock().await;
        if cancel_token.is_cancelled() {
            return;
        }

        let (policy, live_cfg) = {
            let p = self.policy.read().await.clone();
            let c = self.live_config.read().await.clone();
            (p, c)
        };
        let Some(bot) = policy.bot_by_id(bot_id).cloned() else {
            if let Some(tid) = pre_turn_id {
                self.cleanup_room_turn(thread_id, tid, policy.host_id).await;
            }
            return;
        };
        let (eff_profile_id, eff_workspace_id, proj_slug_hint, is_internal_routing) = {
            let store = self.store.read().await;
            match store.state().sessions.get(&thread_id).map(|s| &s.kind) {
                Some(synapse::somad::SessionKind::InternalRoutingThread {
                    profile_id,
                    project_id,
                    ..
                }) => {
                    let proj = store.state().projects.get(project_id);
                    let ws = workspace_id.or_else(|| proj.map(|p| p.workspace_id));
                    let pslug = Self::canonical_project_slug(&live_cfg, *project_id);
                    (Some(*profile_id), ws, pslug, true)
                }
                _ => (None, workspace_id, None, false),
            }
        };
        let active_profile_slug = eff_profile_id.and_then(|pid| {
            live_cfg
                .profiles
                .iter()
                .find(|(slug, pc)| {
                    pc.id
                        .unwrap_or_else(|| crate::config::derive_profile_id(live_cfg.host.id, slug))
                        == pid
                })
                .map(|(slug, _)| slug.clone())
        });
        let profile = crate::config::resolve_scoped_bot_harness_profile(
            &live_cfg,
            &bot.slug,
            active_profile_slug.as_deref(),
            proj_slug_hint.as_deref(),
            is_internal_routing,
        );
        let room_meta = {
            let store = self.store.read().await;
            store
                .state()
                .sessions
                .get(&thread_id)
                .and_then(|s| match &s.kind {
                    SessionKind::GroupRoom {
                        roster_revision,
                        human_members,
                        require_distinct_approver,
                        ..
                    } => Some((
                        *roster_revision,
                        human_members.clone(),
                        *require_distinct_approver,
                    )),
                    _ => None,
                })
        };
        let is_group_room = room_meta.is_some();
        let require_distinct_approver = room_meta.as_ref().is_some_and(|(_, _, d)| *d);
        let viewers: BTreeSet<AuthPrincipal> = if let Some((_, ref members, _)) = room_meta {
            let live_obs = self.live_room_observers(thread_id).await;
            crate::group_room::room_viewers(members, &live_obs)
        } else {
            [caller].into_iter().collect()
        };
        if viewers.is_empty() {
            if let Some(tid) = pre_turn_id {
                self.cleanup_room_turn(thread_id, tid, policy.host_id).await;
            }
            return;
        }
        let viewer_strs: BTreeSet<String> = viewers
            .iter()
            .map(|p| crate::authz::canonical_viewer_id(policy.host_id, p))
            .collect();
        // If this queued turn was admitted under an older audience that no longer covers V_now,
        // abort before priming or dispatch (#2).
        if let Some(ref adm_aud) = admission_aud_opt
            && !viewer_strs.is_subset(adm_aud)
        {
            if let Some(tid) = pre_turn_id {
                self.cleanup_room_turn(thread_id, tid, policy.host_id).await;
            }
            return;
        }
        let auth_ctx = AuthContext {
            actor: AuthPrincipal::local_bot(policy.host_id, bot_id.as_uuid()),
            delegators: turn_delegators.clone(),
            channel_viewers: viewers.clone(),
            workspace_id: eff_workspace_id,
            profile_id: eff_profile_id,
            peer_ceiling: None,
            hops: 0,
            worker_depth: 0,
            workers_spawned: 0,
            active_handoff_ancestors: vec![bot_id.as_uuid()],
            policy_generation: policy.policy_generation,
        };
        let mut candidate_vaults: Vec<String> = policy
            .vault_grants
            .iter()
            .flat_map(|(_, vs, _)| vs.iter().cloned())
            .collect();
        for b in policy.bots_by_slug.values() {
            for v in b.own_vaults.keys() {
                candidate_vaults.push(v.clone());
            }
        }
        candidate_vaults.sort();
        candidate_vaults.dedup();
        let eff_scope =
            evaluate_effective_scope(&policy, &auth_ctx, &bot.slug, &candidate_vaults, None);
        if is_group_room && eff_scope.tier == crate::config::BotCapTier::None {
            if let Some(tid) = pre_turn_id {
                self.cleanup_room_turn(thread_id, tid, policy.host_id).await;
            }
            return;
        }

        // Compute adapter, audience-isolated sandbox cwd, and resume_session_id BEFORE priming
        // so StandingHashCache and standing_hash: None honor session rotation (`INV-PAIR-02`).
        let adapter = adapter_for_profile(&profile);
        let provider_fp = crate::harness::compute_provider_fingerprint(adapter.kind(), &profile);
        let existing_binding = self
            .store
            .read()
            .await
            .get_harness_session(&thread_id.to_string(), bot_id);
        let aud_hash = crate::group_room::audience_hash(&viewer_strs);
        let cwd = if is_group_room {
            crate::group_room::group_room_sandbox_cwd(
                self.worktrees.sandboxes_root(),
                thread_id,
                bot_id,
                &aud_hash,
            )
        } else {
            self.worktrees
                .sandboxes_root()
                .join(format!("thread-{}", thread_id.as_uuid().simple()))
        };
        let _ = ensure_private_dir(self.worktrees.sandboxes_root());
        let _ = ensure_private_dir(&cwd);
        let resume_session_id = existing_binding
            .as_ref()
            .filter(|b| {
                b.can_resume(
                    adapter.kind(),
                    &cwd,
                    &viewer_strs,
                    policy.policy_generation,
                    &provider_fp,
                )
            })
            .map(|b| b.external_session_id.clone());
        let session_or_audience_key = resume_session_id
            .clone()
            .unwrap_or_else(|| aud_hash.clone());
        let force_no_standing_hash = resume_session_id.is_none();

        let turn_id = pre_turn_id.unwrap_or_else(TurnId::new_v4);
        if cancel_token.is_cancelled() {
            return;
        }
        let prime_input = PrimeTurnInput {
            bot_id,
            bot_slug: bot.slug.clone(),
            turn_id,
            channel_id: Some(thread_id.to_string()),
            event_kind: synapse::engram::priming::PrimeEventKind::Message,
            event_text: prompt_text.clone(),
            subject_ids: Vec::new(),
            channel_viewers: viewers.clone(),
            delegators: turn_delegators.clone(),
            workspace_id: eff_workspace_id,
            vault_grants: eff_scope.vault_perms.clone(),
            max_classification: {
                let mut mc = policy
                    .bot_max_classification
                    .get(&bot.slug)
                    .copied()
                    .unwrap_or(Classification::Restricted);
                for p in viewers.iter().chain(std::iter::once(&caller)) {
                    if p.kind == crate::config::PrincipalKind::Human
                        && let Some(&pc) = policy.principal_max_classification.get(&p.id)
                    {
                        mc = mc.min(pc);
                    }
                }
                mc
            },
            policy_generation: policy.policy_generation,
            peer_tainted,
            timeout_override: None,
            session_or_audience_key: Some(session_or_audience_key),
            force_no_standing_hash,
        };

        let Ok(primed) = prime_turn_context(self.engram.as_ref(), prime_input).await else {
            if is_group_room {
                self.cleanup_room_turn(thread_id, turn_id, policy.host_id)
                    .await;
            }
            return;
        };
        let mut degraded_tags = BTreeSet::new();
        if peer_tainted {
            degraded_tags.insert(synapse::engram::SensitiveTag::PeerTainted);
        }
        let degraded_taint = synapse::engram::TaintLabel {
            conf_audience: viewer_strs.clone(),
            integrity_tier: synapse::engram::IntegrityTier::T1VerifiedHuman,
            sensitive_tags: degraded_tags,
        };
        let (assembled_prompt, decision_id, allowed_refs, taint) = match primed {
            TurnPrimeOutcome::Primed(p) => (
                p.assembled_prompt,
                Some(p.decision_id),
                p.allowed_refs,
                p.taint,
            ),
            TurnPrimeOutcome::Degraded {
                reason,
                elapsed,
                assembled_prompt,
            } => {
                let mut store = self.store.write().await;
                let origin =
                    EventStore::local_bot_origin(&policy.daemon_name, &bot.slug, bot_id.as_uuid());
                let _ = store.append_activity(
                    origin,
                    "engram.prime.degraded",
                    format!(
                        "engram priming degraded after {}ms: {reason}",
                        elapsed.as_millis()
                    ),
                );
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                (assembled_prompt, None, BTreeMap::new(), degraded_taint)
            }
        };

        let item_id = ItemId::new_v4();
        let run_id = synapse::ids::RunId::new_v4();
        let active_receipt = {
            let mut store = self.store.write().await;
            let matched = store
                .state()
                .routing_receipts
                .values()
                .filter(|r| {
                    r.internal_thread_id == Some(thread_id)
                        && !matches!(
                            r.status,
                            synapse::somad::RoutingReceiptStatus::Superseded
                                | synapse::somad::RoutingReceiptStatus::Revoked
                        )
                })
                .max_by_key(|r| r.routing_revision)
                .map(|r| (r.receipt_id, r.routing_revision, r.project_id));
            if let Some((receipt_id, routing_revision, _)) = matched {
                let _ = store.append(crate::store::StoredEvent::RoutingReceiptAttemptBound {
                    receipt_id,
                    routing_revision,
                    internal_thread_id: thread_id,
                    run_id,
                });
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
            }
            matched
        };
        {
            let dynamic_secrets: Vec<String> = profile
                .env
                .iter()
                .filter(|(k, v)| crate::harness::is_sensitive_env_key(k) && v.len() >= 4)
                .map(|(_, v)| v.clone())
                .collect();
            let provenance = crate::observability::TraceProvenance {
                profile_id: eff_profile_id,
                workspace_id: eff_workspace_id,
                project_id: active_receipt.and_then(|(_, _, p)| p),
                issue_id: None,
                thread_id: Some(thread_id),
                receipt_id: active_receipt.map(|(id, _, _)| id),
                bot_id: Some(bot_id),
                delegators: turn_delegators
                    .iter()
                    .map(|d| format!("human:{}", d.id))
                    .collect(),
                viewers: viewer_strs.iter().cloned().collect(),
                source_vaults: BTreeSet::new(),
                peer_tainted,
                turn_sequence: None,
            };
            let _ = self
                .trace_journal
                .start_run(run_id, provenance, dynamic_secrets)
                .await;
        }
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<HarnessEvent>(128);
        let tx_deltas = self.turn_deltas_tx.clone();
        let delta_bot_id = Some(bot_id);
        let delta_node = Arc::clone(self);
        let launch_policy_generation = policy.policy_generation;
        let launch_provider_fingerprint = provider_fp.clone();
        let delta_task = tokio::spawn(async move {
            let mut idx = 0u32;
            let mut call_steps: BTreeMap<String, Uuid> = BTreeMap::new();
            while let Some(ev) = ev_rx.recv().await {
                match ev {
                    HarnessEvent::SessionEstablished {
                        external_session_id,
                    } => {
                        if let Some(t) = delta_node
                            .active_room_turns
                            .lock()
                            .await
                            .get_mut(&thread_id)
                            .and_then(|m| m.get_mut(&turn_id))
                        {
                            t.external_session_id = Some(external_session_id);
                            t.session_policy_generation = Some(launch_policy_generation);
                            t.session_provider_fingerprint =
                                Some(launch_provider_fingerprint.clone());
                        }
                    }
                    HarnessEvent::TextDelta { text } => {
                        let _ =
                            tx_deltas.send((thread_id, turn_id, item_id, delta_bot_id, idx, text));
                        idx = idx.saturating_add(1);
                    }
                    HarnessEvent::Usage(usage) => {
                        if !call_steps.contains_key("model:usage") {
                            record_fallback_usage(&delta_node.trace_journal, run_id, &usage).await;
                        }
                    }
                    HarnessEvent::TraceObservation(obs) => {
                        record_trace_observation(
                            &delta_node.trace_journal,
                            run_id,
                            &mut call_steps,
                            obs,
                        )
                        .await;
                    }
                    _ => {}
                }
            }
            idx > 0
        });

        if cancel_token.is_cancelled() {
            let _ = self
                .trace_journal
                .finish_run(
                    run_id,
                    synapse::somad::TraceRunStatus::Cancelled,
                    Some(synapse::somad::TraceCoverage::Unavailable),
                )
                .await;
            return;
        }
        let bound_roster_rev_for_approval =
            admission_roster_rev_opt.or_else(|| room_meta.as_ref().map(|(r, _, _)| *r));
        let mediator: Arc<dyn HarnessPermissionMediator> = Arc::new(NodeApprovalMediator {
            node: Arc::clone(self),
            bot_slug: bot.slug.clone(),
            scope_label: format!("thread:{thread_id}"),
            effective_tier: eff_scope.tier,
            permission_mode: effective_permission_mode(profile.permission_mode, eff_scope.tier),
            ask_before: bot.ask_before.iter().cloned().collect(),
            thread_id: is_group_room.then_some(thread_id),
            bound_roster_revision: bound_roster_rev_for_approval,
            initiator_principal_id: Some(caller.id),
            require_distinct_approver,
            run_id: Some(run_id),
        });
        let profile_env_for_err = profile.env.clone();
        let req = HarnessTurnRequest {
            run_id,
            issue_id: None,
            thread_id: Some(thread_id),
            bot_id,
            bot_slug: bot.slug.clone(),
            prompt: assembled_prompt,
            cwd: cwd.clone(),
            profile,
            effective_tier: eff_scope.tier,
            resume_session_id,
            audience_principals: viewer_strs.clone(),
            policy_generation: policy.policy_generation,
            ask_before: bot.ask_before.iter().cloned().collect(),
        };

        if let Some((roster_rev, _, _)) = &room_meta {
            let mut active = self.active_room_turns.lock().await;
            let map = active.entry(thread_id).or_default();
            if let Some(existing) = map.get_mut(&turn_id) {
                "running".clone_into(&mut existing.state);
                existing.session_policy_generation = Some(policy.policy_generation);
                existing.session_provider_fingerprint = Some(provider_fp.clone());
            } else {
                map.insert(
                    turn_id,
                    crate::group_room::ActiveRoomTurn {
                        turn_id,
                        thread_id,
                        bot_id,
                        initiator: caller,
                        delegators: turn_delegators.clone(),
                        conf_audience: admission_aud_opt
                            .clone()
                            .unwrap_or_else(|| viewer_strs.clone()),
                        roster_revision: admission_roster_rev_opt.unwrap_or(*roster_rev),
                        cancel_token: cancel_token.clone(),
                        peer_tainted,
                        state: "running".to_owned(),
                        steer_guidance: Vec::new(),
                        prompt_text: prompt_text.clone(),
                        external_session_id: None,
                        session_policy_generation: Some(policy.policy_generation),
                        session_provider_fingerprint: Some(provider_fp.clone()),
                        admission_order: crate::group_room::next_admission_order(),
                    },
                );
            }
            let queue: Vec<_> = crate::group_room::ordered_room_queue_views(map, policy.host_id);
            drop(active);
            // Acquire `store` before `active_room_turns` to match admission lock order (#3).
            let mut store = self.store.write().await;
            let live_queue: Vec<_> = self
                .active_room_turns
                .lock()
                .await
                .get(&thread_id)
                .map_or(queue, |m| {
                    crate::group_room::ordered_room_queue_views(m, policy.host_id)
                });
            let _ = store.append_room_event(
                thread_id,
                crate::store::StoredEvent::RoomTurnQueueUpdated {
                    thread_id,
                    queue: live_queue.clone(),
                },
                synapse::somad::SomadEvent::RoomTurnQueueUpdated {
                    thread_id,
                    queue: live_queue,
                },
            );
            for evt in store.drain_broadcasts() {
                let _ = self.events_tx.send(evt);
            }
        }
        self.register_active_bot_turn(
            bot_id.as_uuid(),
            ActiveBotTurn {
                turn_id,
                viewers: viewers.clone(),
                delegators: turn_delegators.clone(),
                workspace_id,
                taint: taint.clone(),
            },
        )
        .await;
        let result =
            dispatch_harness_turn(adapter.as_ref(), req, ev_tx, mediator, cancel_token.clone())
                .await;
        self.remove_active_bot_turn(bot_id.as_uuid(), turn_id).await;
        let emitted_delta = delta_task.await.unwrap_or(true);
        let trace_status = match &result {
            Ok(outcome) if outcome.cancelled => synapse::somad::TraceRunStatus::Cancelled,
            Ok(outcome) if outcome.succeeded => synapse::somad::TraceRunStatus::Succeeded,
            _ => synapse::somad::TraceRunStatus::Failed,
        };
        let coverage_override = self
            .trace_journal
            .get_state(run_id)
            .await
            .filter(|s| s.span_count() == 0)
            .map(|_| synapse::somad::TraceCoverage::Unavailable);
        let _ = self
            .trace_journal
            .finish_run(run_id, trace_status, coverage_override)
            .await;
        self.maybe_spawn_otlp_export(run_id);

        let outcome = match result {
            Ok(outcome) => outcome,
            Err(err) => {
                if is_group_room {
                    self.cleanup_room_turn(thread_id, turn_id, policy.host_id)
                        .await;
                }
                let diag =
                    crate::harness::redact_secrets_with_env(&err.to_string(), &profile_env_for_err);
                let origin =
                    EventStore::local_bot_origin(&policy.daemon_name, &bot.slug, bot_id.as_uuid());
                let mut store = self.store.write().await;
                let _ = store.append_activity(origin, "harness.turn.failed", diag);
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                drop(store);
                if emitted_delta {
                    let mut failed = self.failed_turns.write().await;
                    if failed.len() > 1024 {
                        failed.clear();
                    }
                    failed.insert(turn_id);
                    drop(failed);
                    let _ = self.thread_resync_tx.send((thread_id, turn_id));
                }
                return;
            }
        };
        if !outcome.succeeded && !outcome.cancelled {
            if is_group_room {
                self.cleanup_room_turn(thread_id, turn_id, policy.host_id)
                    .await;
            }
            let diag =
                crate::harness::redact_secrets_with_env(&outcome.exit_reason, &profile_env_for_err);
            let origin =
                EventStore::local_bot_origin(&policy.daemon_name, &bot.slug, bot_id.as_uuid());
            let mut store = self.store.write().await;
            let _ = store.append_activity(origin, "harness.turn.failed", diag);
            for evt in store.drain_broadcasts() {
                let _ = self.events_tx.send(evt);
            }
            drop(store);
            if emitted_delta {
                let mut failed = self.failed_turns.write().await;
                if failed.len() > 1024 {
                    failed.clear();
                }
                failed.insert(turn_id);
                drop(failed);
                let _ = self.thread_resync_tx.send((thread_id, turn_id));
            }
            return;
        }
        if outcome.succeeded && !outcome.cancelled && !outcome.reply_text.is_empty() {
            let origin =
                EventStore::local_bot_origin(&policy.daemon_name, &bot.slug, bot_id.as_uuid());
            let mut store = self.store.write().await;
            // Re-verify cancellation, initiator membership, and audience inside the commit
            // critical section BEFORE removing from active_room_turns (#3, #4).
            let final_delegators = if is_group_room {
                let mut active = self.active_room_turns.lock().await;
                let removed = active.get_mut(&thread_id).and_then(|m| m.remove(&turn_id));
                let queue: Vec<_> = active
                    .get(&thread_id)
                    .map(|m| crate::group_room::ordered_room_queue_views(m, policy.host_id))
                    .unwrap_or_default();
                if active.get(&thread_id).is_some_and(BTreeMap::is_empty) {
                    active.remove(&thread_id);
                }
                drop(active);
                let _ = store.append_room_event(
                    thread_id,
                    crate::store::StoredEvent::RoomTurnQueueUpdated {
                        thread_id,
                        queue: queue.clone(),
                    },
                    synapse::somad::SomadEvent::RoomTurnQueueUpdated { thread_id, queue },
                );
                removed.map_or_else(|| vec![caller], |t| t.delegators)
            } else {
                vec![caller]
            };
            if cancel_token.is_cancelled() || self.failed_turns.read().await.contains(&turn_id) {
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
                return;
            }
            let commit_roster_rev =
                store
                    .state()
                    .sessions
                    .get(&thread_id)
                    .and_then(|s| match &s.kind {
                        SessionKind::GroupRoom {
                            roster_revision,
                            human_members,
                            ..
                        } => Some((*roster_revision, human_members.clone())),
                        _ => None,
                    });
            if let Some((rev, members)) = commit_roster_rev {
                let current_ids: BTreeSet<String> = members
                    .iter()
                    .map(|m| {
                        crate::authz::canonical_viewer_id(
                            policy.host_id,
                            &crate::group_room::principal_ref_to_auth(&m.principal),
                        )
                    })
                    .collect();
                let initiator_still_member = members
                    .iter()
                    .any(|m| crate::group_room::principal_ref_to_auth(&m.principal) == caller);
                if !current_ids.is_subset(&viewer_strs) || !initiator_still_member {
                    for evt in store.drain_broadcasts() {
                        let _ = self.events_tx.send(evt);
                    }
                    return;
                }
                let commit_res = store.commit_group_room_turn_with_ids(
                    thread_id,
                    turn_id,
                    item_id,
                    origin,
                    outcome.reply_text.clone(),
                    peer_tainted,
                    rev,
                    viewer_strs.clone(),
                    Vec::new(),
                    None,
                    None,
                    Some(HostId::from_uuid(policy.host_id)),
                    None,
                    None,
                );
                if commit_res.is_err() {
                    for evt in store.drain_broadcasts() {
                        let _ = self.events_tx.send(evt);
                    }
                    drop(store);
                    let mut failed = self.failed_turns.write().await;
                    if failed.len() > 1024 {
                        failed.clear();
                    }
                    failed.insert(turn_id);
                    drop(failed);
                    let _ = self.thread_resync_tx.send((thread_id, turn_id));
                    return;
                }
            } else {
                let commit_res = store.commit_turn_with_ids(
                    thread_id,
                    turn_id,
                    item_id,
                    origin,
                    outcome.reply_text.clone(),
                    peer_tainted,
                    None,
                );
                if commit_res.is_err() {
                    for evt in store.drain_broadcasts() {
                        let _ = self.events_tx.send(evt);
                    }
                    drop(store);
                    let mut failed = self.failed_turns.write().await;
                    if failed.len() > 1024 {
                        failed.clear();
                    }
                    failed.insert(turn_id);
                    drop(failed);
                    let _ = self.thread_resync_tx.send((thread_id, turn_id));
                    return;
                }
            }
            if let Some(sid) = outcome.external_session_id {
                let _ = store.bind_harness_session(
                    &thread_id.to_string(),
                    bot_id,
                    HarnessSessionBinding {
                        adapter_kind: adapter.kind(),
                        external_session_id: sid,
                        cwd,
                        audience_principals: viewer_strs,
                        policy_generation: policy.policy_generation,
                        provider_fingerprint: provider_fp,
                    },
                );
            }
            for evt in store.drain_broadcasts() {
                let _ = self.events_tx.send(evt);
            }
            drop(store);

            let _ = self
                .engram
                .writeback_turn(PostTurnWritebackInput {
                    bot_id,
                    bot_slug: bot.slug,
                    turn_id,
                    channel_id: Some(thread_id.to_string()),
                    workspace_id,
                    channel_viewers: viewers,
                    delegators: final_delegators,
                    policy_generation: policy.policy_generation,
                    max_classification: Classification::Internal,
                    taint,
                    decision_id,
                    allowed_refs,
                    reply_text: outcome.reply_text,
                })
                .await;
        } else {
            if is_group_room {
                self.cleanup_room_turn(thread_id, turn_id, policy.host_id)
                    .await;
            }
            if emitted_delta {
                // Suppress any queued deltas for this failed turn and clear client in-flight buffers.
                let mut failed = self.failed_turns.write().await;
                if failed.len() > 1024 {
                    failed.clear();
                }
                failed.insert(turn_id);
                drop(failed);
                let _ = self.thread_resync_tx.send((thread_id, turn_id));
            }
        }
    }

    /// Reconciles any `Queued` or `Running` runs stranded by a crash after reservation
    /// and prunes stale Git worktrees across known project repositories.
    pub async fn reconcile_unfinished_runs(self: &Arc<Self>) {
        let (pending, repos) = {
            let store = self.store.read().await;
            let pending: Vec<_> = store
                .state()
                .runs
                .values()
                .filter(|r| {
                    matches!(
                        r.state,
                        synapse::somad::RunState::Queued | synapse::somad::RunState::Running
                    )
                })
                .map(|r| (r.run_id, r.issue_id, r.bot_id, r.state))
                .collect();
            let repos: Vec<PathBuf> = store
                .state()
                .projects
                .values()
                .filter_map(|p| WorktreeManager::resolve_project_repo_root(&p.resources))
                .collect();
            (pending, repos)
        };
        self.worktrees.prune_stale_worktrees(&repos).await;
        for (run_id, issue_id, bot_id, state) in pending {
            if state == synapse::somad::RunState::Running {
                let mut store = self.store.write().await;
                let _ = store.append_run_log(
                    run_id,
                    "warn",
                    "reconciled stranded Running run after daemon restart".to_owned(),
                );
                let _ = store.finish_run(run_id, synapse::somad::RunState::Failed);
                for evt in store.drain_broadcasts() {
                    let _ = self.events_tx.send(evt);
                }
            } else {
                let _ = self.execute_and_finish_run(run_id, issue_id, bot_id).await;
            }
        }
    }

    /// Sends an accepted cross-server handoff over mTLS 1.3 `PeerTls` (`ALPN synapse-peer/1`)
    /// with RFC 9266 `EXPORTER-Channel-Binding` Ed25519 transcript proof.
    /// Sends a federated `GroupRoom` chat message to a pinned peer over mTLS 1.3 `synapse-peer/1`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_outbound_peer_group_chat(
        &self,
        peer: &crate::authz::CompiledPeer,
        command_id: synapse::ids::CommandId,
        sender_id: Uuid,
        sender_slug: String,
        thread_id: ThreadId,
        text: String,
        expected_roster_revision: u64,
        expected_settings_revision: u64,
        human_only: bool,
        hops: u8,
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
        let req = crate::transport::peer_tls::PeerGroupChatRequest {
            auth,
            sender_command_id: command_id,
            sender_id,
            sender_slug,
            thread_id,
            text,
            expected_roster_revision,
            expected_settings_revision,
            human_only,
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
            if n == 0 || dec.push(&buf[..n]).is_err() {
                return Err(ErrorCode::Unavailable);
            }
        }
    }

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
    /// Verifies and dispatches an inbound federated `GroupRoom` chat message over `synapse-peer/1`.
    pub async fn handle_inbound_peer_group_chat(
        self: &Arc<Self>,
        req: &crate::transport::peer_tls::PeerGroupChatRequest,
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
        let now = crate::fs_util::now_unix_secs();
        let peer_ok = policy
            .peers_by_host_id
            .get(&rec.host_id)
            .and_then(|alias| policy.peers_by_alias.get(alias))
            .is_some_and(|peer| {
                peer.inbound_grants.iter().any(|grant| {
                    grant.expires_at_unix.is_none_or(|exp| exp > now)
                        && grant
                            .allowed_actions
                            .contains(&crate::config::PeerAction::GroupChat)
                })
            });
        if !peer_ok {
            return reject(ErrorCode::Forbidden);
        }
        let ctx = ConnectionContext {
            trust: TransportTrust::PeerTls,
            role: ConnectionRole::Peer,
            principal_id: format!("peer:{}:human:{}", rec.host_id, req.sender_id),
            principal_uuid: req.sender_id,
            scoped_bot: None,
            delegators: Vec::new(),
            capabilities: somad_offered_capabilities(),
        };
        let send_req = SomadRequest::SendChatMessage {
            command_id: req.sender_command_id,
            thread_id: req.thread_id,
            text: req.text.clone(),
            mentions: Vec::new(),
            reply_to_turn_id: None,
            delivery_mode: synapse::somad::ChatDeliveryMode::Queue,
            target_turn_id: None,
            human_only: req.human_only,
            expected_roster_revision: Some(req.expected_roster_revision),
            expected_settings_revision: Some(req.expected_settings_revision),
        };
        match self.handle_request(&ctx, RequestId(0), send_req).await {
            Ok(_) => {
                let receipt_hash = sha256_hex(
                    format!(
                        "{dedup_id}|{}|{}|{}",
                        rec.enrollment_id, policy.policy_generation, req.thread_id
                    )
                    .as_bytes(),
                );
                PeerHandoffResponse {
                    ok: true,
                    code: None,
                    dedup_id,
                    receipt_hash: Some(receipt_hash),
                }
            }
            Err(err) => reject(err.code),
        }
    }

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

    #[allow(clippy::too_many_lines)]
    async fn create_terminology_approval(
        &self,
        id: RequestId,
        policy: &CompiledPolicy,
        ctx: &ConnectionContext,
        gw_req: &synapse::somad::EngramTerminologyGatewayRequest,
    ) -> Result<Option<synapse::ids::ApprovalId>, ErrorFrame> {
        let synapse::somad::EngramTerminologyGatewayRequest::UpsertTerm {
            vault_id,
            term_id,
            base_revision,
            term,
            aliases,
            definition,
            markdown_body,
            examples,
            see_also,
            case_sensitive,
            acronym,
            classification,
            audience,
            approval_id: None,
            ..
        } = gw_req
        else {
            return Ok(None);
        };
        let payload_sha256 = synapse::engram::terminology_upsert_payload_sha256(
            *vault_id,
            *term_id,
            *base_revision,
            term,
            aliases.as_deref(),
            definition,
            markdown_body.as_deref(),
            examples.as_deref(),
            see_also.as_deref(),
            *case_sensitive,
            *acronym,
            *classification,
            audience.as_ref(),
        );
        let aid = synapse::ids::ApprovalId::new_v4();
        let requester_name = ctx.scoped_bot.as_ref().map_or("owner", AgentSlug::as_str);
        let requester =
            QualifiedAddress::parse(&format!("{requester_name}@{}", policy.daemon_name)).map_err(
                |_| {
                    ErrorFrame::request(id, ErrorCode::Internal, "invalid requester address", false)
                },
            )?;
        let now_str = crate::fs_util::format_unix_secs(crate::fs_util::now_unix_secs());
        let record = synapse::somad::ApprovalRecord {
            approval_id: aid,
            requester: requester.clone(),
            host_id: HostId::from_uuid(policy.host_id),
            requested_action: "terminology_upsert".to_owned(),
            scope: format!("vault:{vault_id}"),
            consequences: format!("Upsert terminology entry '{term}' in vault {vault_id}"),
            state: synapse::somad::ApprovalState::Pending,
            revision: 1,
            expires_at: crate::fs_util::format_unix_secs(crate::fs_util::now_unix_secs() + 300),
        };
        let meta = crate::store::ApprovalMeta {
            target_bot_slug: ctx
                .scoped_bot
                .as_ref()
                .map_or_else(String::new, |s| s.as_str().to_owned()),
            payload_sha256: payload_sha256.clone(),
            policy_generation: policy.policy_generation,
            required_approver_circles: Vec::new(),
            held_run: None,
            approved_by: None,
            approved_at: None,
            thread_id: None,
            bound_roster_revision: None,
            initiator_principal_id: Some(ctx.principal_uuid),
            require_distinct_approver: false,
        };
        let mut store = self.store.write().await;
        let stale_ids: Vec<synapse::ids::ApprovalId> = store
            .state()
            .approvals
            .iter()
            .filter_map(|(aid, rec)| {
                if rec.state != synapse::somad::ApprovalState::Pending
                    || rec.requested_action != "terminology_upsert"
                    || rec.requester != requester
                {
                    return None;
                }
                let meta = store.state().approval_meta.get(aid)?;
                if meta.payload_sha256 != payload_sha256 {
                    return None;
                }
                (rec.expires_at.as_str() <= now_str.as_str()
                    || meta.policy_generation != policy.policy_generation)
                    .then_some(*aid)
            })
            .collect();
        for stale_aid in stale_ids {
            let _ = store.expire_approval(stale_aid);
        }
        if let Some(existing_aid) = store.state().approvals.iter().find_map(|(aid, rec)| {
            (rec.state == synapse::somad::ApprovalState::Pending
                && rec.requested_action == "terminology_upsert"
                && rec.requester == requester
                && rec.expires_at.as_str() > now_str.as_str()
                && store.state().approval_meta.get(aid).is_some_and(|m| {
                    m.payload_sha256 == payload_sha256
                        && m.policy_generation == policy.policy_generation
                }))
            .then_some(*aid)
        }) {
            for evt in store.drain_broadcasts() {
                let _ = self.events_tx.send(evt);
            }
            return Ok(Some(existing_aid));
        }
        store
            .create_approval(record, meta)
            .map_err(|c| ErrorFrame::request(id, c, "failed to persist approval", false))?;
        for evt in store.drain_broadcasts() {
            let _ = self.events_tx.send(evt);
        }
        Ok(Some(aid))
    }

    async fn bot_turn_lock(&self, bot_id: Uuid) -> Arc<Mutex<()>> {
        let mut map = self.bot_turn_locks.lock().await;
        map.entry(bot_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn register_active_bot_turn(&self, bot_id: Uuid, turn: ActiveBotTurn) {
        self.active_bot_turns
            .lock()
            .await
            .entry(bot_id)
            .or_default()
            .push(turn);
    }

    async fn remove_active_bot_turn(&self, bot_id: Uuid, turn_id: TurnId) {
        let mut active = self.active_bot_turns.lock().await;
        if let Some(turns) = active.get_mut(&bot_id) {
            turns.retain(|t| t.turn_id != turn_id);
            if turns.is_empty() {
                active.remove(&bot_id);
            }
        }
    }

    async fn cleanup_room_turn(&self, thread_id: ThreadId, turn_id: TurnId, host_id: Uuid) {
        // Acquire `store` before `active_room_turns` to match admission lock order (#3).
        let mut store = self.store.write().await;
        let queue = {
            let mut active = self.active_room_turns.lock().await;
            let removed = active
                .get_mut(&thread_id)
                .and_then(|m| m.remove(&turn_id))
                .is_some();
            if !removed {
                return;
            }
            let q: Vec<_> = active
                .get(&thread_id)
                .map(|m| crate::group_room::ordered_room_queue_views(m, host_id))
                .unwrap_or_default();
            if active.get(&thread_id).is_some_and(BTreeMap::is_empty) {
                active.remove(&thread_id);
            }
            q
        };
        let _ = store.append_room_event(
            thread_id,
            crate::store::StoredEvent::RoomTurnQueueUpdated {
                thread_id,
                queue: queue.clone(),
            },
            synapse::somad::SomadEvent::RoomTurnQueueUpdated { thread_id, queue },
        );
        for evt in store.drain_broadcasts() {
            let _ = self.events_tx.send(evt);
        }
    }

    async fn decorate_thread_snapshot(
        &self,
        policy: &CompiledPolicy,
        actor: &AuthPrincipal,
        snapshot: &mut SomadSnapshot,
    ) {
        let SomadSnapshot::Thread {
            session,
            turns,
            roster,
            scope_summary,
            live_presence,
            turn_queue,
        } = snapshot
        else {
            return;
        };
        if !matches!(session.kind, SessionKind::GroupRoom { .. }) {
            return;
        }
        let tid = session.thread_id;
        let live_obs = self.live_room_observers(tid).await;
        let v_now_ids: BTreeSet<String> = match &session.kind {
            SessionKind::GroupRoom { human_members, .. } => {
                crate::group_room::room_viewers(human_members, &live_obs)
                    .iter()
                    .map(|p| crate::authz::canonical_viewer_id(policy.host_id, p))
                    .collect()
            }
            _ => BTreeSet::new(),
        };
        turns.retain(|t| {
            crate::group_room::is_turn_visible_to_member(session, t, actor, &v_now_ids)
        });
        let presence = self.read_live_presence(tid).await;
        let queue = self.read_room_turn_queue(tid, policy.host_id).await;
        let built_roster = crate::group_room::build_roster_view(
            policy,
            session,
            actor,
            &live_obs,
            presence.clone(),
            queue.clone(),
        );
        *scope_summary = built_roster.as_ref().map(|r| r.scope_summary.clone());
        *roster = built_roster;
        *live_presence = presence;
        *turn_queue = queue;
    }

    pub(crate) fn caller_auth_principal(
        policy: &CompiledPolicy,
        ctx: &ConnectionContext,
    ) -> AuthPrincipal {
        if ctx.scoped_bot.is_some() {
            AuthPrincipal::local_bot(policy.host_id, ctx.principal_uuid)
        } else if let Some(rest) = ctx.principal_id.strip_prefix("peer:")
            && let Some((host_str, _)) = rest.split_once(':')
            && let Ok(remote_host_id) = Uuid::parse_str(host_str)
        {
            AuthPrincipal {
                issuer: remote_host_id,
                kind: crate::config::PrincipalKind::Human,
                id: ctx.principal_uuid,
            }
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

    fn canonical_tracker_uuid(policy: &CompiledPolicy, alias: &str) -> Uuid {
        if let Some(cfg) = policy.trackers.get(alias)
            && cfg.kind == synapse::tracker::TrackerProviderKind::Gitlab
            && let Some(base_url) = &cfg.base_url
        {
            let normalized = base_url.trim().trim_end_matches('/').to_ascii_lowercase();
            let instance_key = format!("gitlab-instance:{normalized}");
            return synapse::ids::derive_tracker_uuid(
                HostId::from_uuid(policy.host_id),
                &instance_key,
            );
        }
        synapse::ids::derive_tracker_uuid(HostId::from_uuid(policy.host_id), alias)
    }

    const fn priority_to_wire(priority: synapse::somad::IssuePriority) -> &'static str {
        match priority {
            synapse::somad::IssuePriority::Urgent => "urgent",
            synapse::somad::IssuePriority::High => "high",
            synapse::somad::IssuePriority::Medium => "medium",
            synapse::somad::IssuePriority::Low => "low",
            synapse::somad::IssuePriority::None => "none",
        }
    }

    fn project_tracker_summary(
        policy: &CompiledPolicy,
        project_id: synapse::ids::ProjectId,
    ) -> Option<synapse::tracker::ProjectTrackerSummary> {
        let binding = policy.project_trackers.get(&project_id)?;
        let cfg = policy.trackers.get(&binding.tracker)?;
        let (display_target, capabilities) = match cfg.kind {
            synapse::tracker::TrackerProviderKind::Soma => (
                "soma-local".to_owned(),
                synapse::tracker::TrackerCapabilities::builtin(),
            ),
            synapse::tracker::TrackerProviderKind::Github => {
                let target = match (&cfg.owner, &cfg.repo) {
                    (Some(owner), Some(repo)) => format!("{owner}/{repo}"),
                    _ => cfg.base_url.clone().unwrap_or_else(|| "github".to_owned()),
                };
                let caps = synapse::tracker::TrackerCapabilities {
                    status_mode: synapse::tracker::StatusMode::EmulatedLabels,
                    native_threads: false,
                    scoped_labels: false,
                    custom_statuses: false,
                    sub_issues: false,
                    blocking_relations: false,
                    private_notes: false,
                    optimistic_lock: false,
                    webhooks: cfg.webhook_secret.is_some(),
                };
                (target, caps)
            }
            synapse::tracker::TrackerProviderKind::Gitlab => {
                let target = cfg
                    .project_path
                    .clone()
                    .or_else(|| cfg.base_url.clone())
                    .unwrap_or_else(|| "gitlab".to_owned());
                let status_mode = if cfg.scoped_labels {
                    synapse::tracker::StatusMode::NativeScopedLabels
                } else {
                    synapse::tracker::StatusMode::EmulatedLabels
                };
                let caps = synapse::tracker::TrackerCapabilities {
                    status_mode,
                    native_threads: true,
                    scoped_labels: cfg.scoped_labels,
                    custom_statuses: false,
                    sub_issues: false,
                    blocking_relations: true,
                    private_notes: true,
                    optimistic_lock: false,
                    webhooks: cfg.webhook_secret.is_some(),
                };
                (target, caps)
            }
            synapse::tracker::TrackerProviderKind::Redmine => {
                let target = cfg
                    .project_identifier
                    .clone()
                    .or_else(|| cfg.base_url.clone())
                    .unwrap_or_else(|| "redmine".to_owned());
                let caps = synapse::tracker::TrackerCapabilities {
                    status_mode: synapse::tracker::StatusMode::NativeFields,
                    native_threads: false,
                    scoped_labels: false,
                    custom_statuses: true,
                    sub_issues: true,
                    blocking_relations: true,
                    private_notes: true,
                    optimistic_lock: cfg.optimistic_lock,
                    webhooks: cfg.webhook_secret.is_some(),
                };
                (target, caps)
            }
            synapse::tracker::TrackerProviderKind::Plugin => {
                let target = cfg
                    .plugin_command
                    .clone()
                    .unwrap_or_else(|| "plugin".to_owned());
                let caps = synapse::tracker::TrackerCapabilities {
                    status_mode: synapse::tracker::StatusMode::BinaryOnly,
                    native_threads: false,
                    scoped_labels: false,
                    custom_statuses: false,
                    sub_issues: false,
                    blocking_relations: false,
                    private_notes: false,
                    optimistic_lock: false,
                    webhooks: false,
                };
                (target, caps)
            }
        };
        Some(synapse::tracker::ProjectTrackerSummary {
            tracker_alias: binding.tracker.clone(),
            provider: cfg.kind,
            display_target,
            write_mode: binding.write_mode,
            post_run_summary_comment: binding.post_run_summary_comment,
            status_mode: capabilities.status_mode,
            capabilities,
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
        decorated.tracker_binding = Self::project_tracker_summary(policy, project.project_id);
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
            SessionKind::InternalRoutingThread {
                profile_id: _,
                project_id,
                lead_bot_id: _,
            } => store.state().projects.get(project_id).is_some_and(|p| {
                policy.can_view_project(p.workspace_id, *project_id, actor, &ctx.delegators)
            }),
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
            SessionKind::GroupRoom { human_members, .. } => {
                crate::group_room::find_member_role(human_members, actor).is_some()
            }
        }
    }

    fn can_view_comment(
        policy: &CompiledPolicy,
        ctx: &ConnectionContext,
        actor: &AuthPrincipal,
        store: &EventStore,
        comment: &synapse::somad::IssueComment,
    ) -> bool {
        if comment.visibility != synapse::tracker::CommentVisibility::Internal {
            return true;
        }
        let resolved_id = store.resolve_issue_id(comment.issue_id);
        let Some(issue) = store.state().issues.get(&resolved_id) else {
            return false;
        };
        let Some(binding) = policy.project_trackers.get(&issue.project_id) else {
            return ctx.role != ConnectionRole::Observer;
        };
        let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
            policy,
            &binding.tracker,
            actor,
            &ctx.delegators,
            &[],
            None,
        );
        crate::tracker_sync::can_read_internal_comments(policy, &binding.tracker, &eff, actor)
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
                if let Some(binding) = policy.project_trackers.get(project_id) {
                    let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                        policy,
                        &binding.tracker,
                        actor,
                        &ctx.delegators,
                        &[],
                        None,
                    );
                    if !eff.contains(&crate::config::TrackerPerm::Read) {
                        return false;
                    }
                }
                store.state().projects.get(project_id).is_some_and(|p| {
                    policy.can_view_project(p.workspace_id, *project_id, actor, &ctx.delegators)
                })
            }
            SomadSubscriptionTarget::Issue { issue_id } => {
                let resolved_id = store.resolve_issue_id(*issue_id);
                store.state().issues.get(&resolved_id).is_some_and(|i| {
                    if let Some(binding) = policy.project_trackers.get(&i.project_id) {
                        let eff = crate::tracker_sync::evaluate_effective_tracker_perms(
                            policy,
                            &binding.tracker,
                            actor,
                            &ctx.delegators,
                            &[],
                            None,
                        );
                        if !eff.contains(&crate::config::TrackerPerm::Read) {
                            return false;
                        }
                    }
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
        let mut next_providers = BTreeMap::new();
        {
            let store = self.store.read().await;
            for (alias, tc) in &new_policy.trackers {
                if let Ok(provider) =
                    crate::tracker_sync::build_provider_from_config(tc, self.secret_broker.as_ref())
                {
                    for issue in store.state().issues.values() {
                        if let Some(ext_ref) = &issue.external_ref
                            && ext_ref.tracker_alias == *alias
                        {
                            provider.register_external_iid(&ext_ref.external_id, &ext_ref.display);
                        }
                    }
                    let prefix = format!("{alias}:");
                    for (key, thread_id) in &store.state().external_comment_threads {
                        if let Some(ext_comment_id) = key.strip_prefix(&prefix) {
                            provider.register_comment_thread(ext_comment_id, thread_id);
                        }
                    }
                    next_providers.insert(alias.clone(), provider);
                }
            }
        }
        self.tracker_coord.replace_providers(next_providers).await;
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
        crate::profiles_spaces::flush_pending_audits(&self).await;
        let unix_listener = LocalUnixListener::bind(&unix_path)?;
        let node_audit = Arc::downgrade(&self);
        let audit_retry_task = AbortOnDrop(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(node) = node_audit.upgrade() else {
                    break;
                };
                crate::profiles_spaces::flush_pending_audits(&node).await;
            }
        }));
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

        let admin_sock_path = self
            .config
            .host
            .listen_unix
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(
                || self.state_dir.join("run/somad-admin.sock"),
                |p| p.join("somad-admin.sock"),
            );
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
            let server_cfg = crate::transport::peer_tls::build_peer_server_config_dynamic(
                &self.tls_identity,
                self.peers.live_pinned_spkis(),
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
                                if let Ok(Some(msg)) =
                                    dec.try_next::<crate::transport::peer_tls::PeerInboundMessage>()
                                {
                                    break Some(msg);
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
                            let Some(msg) = req_opt else {
                                return;
                            };
                            let (eid, auth_host_id, sender_cmd_id) = match &msg {
                                crate::transport::peer_tls::PeerInboundMessage::GroupChat(r) => {
                                    (r.auth.enrollment_id, r.auth.host_id, r.sender_command_id)
                                }
                                crate::transport::peer_tls::PeerInboundMessage::Handoff(r) => {
                                    (r.auth.enrollment_id, r.auth.host_id, r.sender_command_id)
                                }
                            };
                            let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel();
                            node.active_peer_conns
                                .lock()
                                .await
                                .entry(eid)
                                .or_default()
                                .push((conn_id, cancel_tx));
                            let dedup_id = crate::transport::peer_tls::peer_dedup_command_id(
                                HostId::from_uuid(auth_host_id),
                                sender_cmd_id,
                            );
                            tokio::select! {
                                _ = &mut cancel_rx => {}
                                () = async {
                                    let resp = match &msg {
                                        crate::transport::peer_tls::PeerInboundMessage::GroupChat(r) => {
                                            node.handle_inbound_peer_group_chat(r, &cb, dedup_id).await
                                        }
                                        crate::transport::peer_tls::PeerInboundMessage::Handoff(r) => {
                                            node.handle_inbound_peer_handoff(r, &cb, dedup_id).await
                                        }
                                    };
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
        drop(audit_retry_task);
        unix_task.abort();
        admin_task.abort();
        for t in tcp_tasks {
            t.abort();
        }
        Ok(())
    }
}

/// Aborts a spawned task when dropped so failed startups or cancellations never leak background loops.
struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Interactive human-in-the-loop permission mediator backed by durable `ApprovalRecord`s.
async fn record_fallback_usage(
    journal: &crate::observability::TraceJournalManager,
    run_id: synapse::ids::RunId,
    usage: &crate::harness::HarnessUsage,
) {
    if usage.input_tokens == 0
        && usage.output_tokens == 0
        && usage.cached_input_tokens == 0
        && usage.cost_usd_micros.is_none()
    {
        return;
    }
    let usage_step_id = Uuid::new_v5(&run_id.as_uuid(), b"model:usage");
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "gen_ai.operation.name".to_owned(),
        serde_json::Value::String("chat".to_owned()),
    );
    attrs.insert(
        "gen_ai.usage.input_tokens".to_owned(),
        serde_json::json!(usage.input_tokens),
    );
    attrs.insert(
        "gen_ai.usage.output_tokens".to_owned(),
        serde_json::json!(usage.output_tokens),
    );
    if usage.cached_input_tokens > 0 {
        attrs.insert(
            "gen_ai.usage.cache_read.input_tokens".to_owned(),
            serde_json::json!(usage.cached_input_tokens),
        );
    }
    let _ = journal
        .record_step_start(
            run_id,
            usage_step_id,
            Some("model:usage:start".to_owned()),
            None,
            synapse::somad::TraceStepKind::Model,
            "model_turn",
            synapse::somad::TraceContentType::ApplicationJson,
            synapse::somad::TraceContentType::ApplicationJson,
            attrs.clone(),
        )
        .await;
    let _ = journal
        .record_step_finish(
            run_id,
            usage_step_id,
            Some("model:usage:finish".to_owned()),
            synapse::somad::TraceStepStatus::Succeeded,
            None,
            attrs,
            Vec::new(),
            Some(crate::observability::StepUsageMetrics {
                tokens_in: Some(usage.input_tokens),
                tokens_out: Some(usage.output_tokens),
                tokens_cached: Some(usage.cached_input_tokens),
                cost_usd_micros: usage.cost_usd_micros,
                billable: true,
            }),
            None,
        )
        .await;
}

async fn record_trace_observation(
    journal: &crate::observability::TraceJournalManager,
    run_id: synapse::ids::RunId,
    call_steps: &mut BTreeMap<String, Uuid>,
    obs: crate::harness::TraceObservation,
) {
    use crate::harness::TraceObservation;
    match obs {
        TraceObservation::StepStart {
            source_event_id,
            native_call_id,
            parent_native_call_id,
            kind,
            name,
            content_type,
            attributes,
        } => {
            let step_id = Uuid::new_v5(&run_id.as_uuid(), native_call_id.as_bytes());
            let parent_step_id =
                parent_native_call_id.and_then(|pid| call_steps.get(&pid).copied());
            call_steps.insert(native_call_id, step_id);
            journal
                .record_step_start(
                    run_id,
                    step_id,
                    source_event_id,
                    parent_step_id,
                    kind,
                    &name,
                    content_type,
                    content_type,
                    attributes,
                )
                .await;
        }
        TraceObservation::StepChunk {
            source_event_id,
            native_call_id,
            field,
            content_type,
            data,
        } => {
            if let Some(&step_id) = call_steps.get(&native_call_id) {
                journal
                    .record_step_chunk(run_id, step_id, source_event_id, field, content_type, &data)
                    .await;
            } else {
                journal
                    .mark_coverage(run_id, synapse::somad::TraceCoverage::Partial)
                    .await;
            }
        }
        TraceObservation::StepFinish {
            source_event_id,
            native_call_id,
            status,
            attributes,
            usage,
            counters,
        } => {
            if let Some(&step_id) = call_steps.get(&native_call_id) {
                journal
                    .record_step_finish(
                        run_id,
                        step_id,
                        source_event_id,
                        status,
                        None,
                        attributes,
                        Vec::new(),
                        usage,
                        counters,
                    )
                    .await;
            } else {
                journal
                    .mark_coverage(run_id, synapse::somad::TraceCoverage::Partial)
                    .await;
            }
        }
        TraceObservation::ConsoleOnlyObserved => {
            journal
                .mark_coverage(run_id, synapse::somad::TraceCoverage::Unavailable)
                .await;
        }
    }
}

struct NodeApprovalMediator {
    node: Arc<SomadNode>,
    bot_slug: String,
    scope_label: String,
    effective_tier: crate::config::BotCapTier,
    permission_mode: crate::config::HarnessPermissionMode,
    ask_before: Vec<String>,
    thread_id: Option<ThreadId>,
    bound_roster_revision: Option<u64>,
    initiator_principal_id: Option<Uuid>,
    require_distinct_approver: bool,
    run_id: Option<synapse::ids::RunId>,
}

impl HarnessPermissionMediator for NodeApprovalMediator {
    #[allow(clippy::too_many_lines)]
    fn request_permission<'a>(
        &'a self,
        req: PermissionRequest,
        cancel: CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = PermissionDecision> + Send + 'a>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return PermissionDecision::Cancelled;
            }
            // Enforce BotCapTier::Chat / Observe / ReadOnly attenuation immediately.
            if req.is_mutating
                && (self.effective_tier < crate::config::BotCapTier::Act
                    || self.permission_mode == crate::config::HarnessPermissionMode::ReadOnly)
            {
                return PermissionDecision::Deny {
                    reason: "effective capability tier is read-only".to_owned(),
                };
            }
            let ask_match = self.ask_before.iter().any(|gate| {
                gate == "*"
                    || gate.eq_ignore_ascii_case(&req.tool_name)
                    || gate.eq_ignore_ascii_case(&req.action)
            });
            let needs_human = req.is_mutating
                && (self.permission_mode == crate::config::HarnessPermissionMode::Mediate
                    || ask_match);
            if !needs_human {
                let allow_opt = req
                    .options
                    .iter()
                    .find(|o| o.kind.starts_with("allow"))
                    .map(|o| o.option_id.clone());
                return PermissionDecision::Allow {
                    option_id: allow_opt,
                };
            }

            let policy = self.node.policy.read().await.clone();
            let approval_id = synapse::ids::ApprovalId::new_v4();
            let payload_digest = sha256_hex(
                format!("{}:{}:{}", self.scope_label, req.action, req.tool_name).as_bytes(),
            );
            let requester =
                QualifiedAddress::parse(&format!("{}@{}", self.bot_slug, policy.daemon_name))
                    .unwrap_or_else(|_| QualifiedAddress::parse("bot@soma").expect("valid"));
            let record = synapse::somad::ApprovalRecord {
                approval_id,
                requester,
                host_id: HostId::from_uuid(policy.host_id),
                requested_action: req.action.clone(),
                scope: self.scope_label.clone(),
                consequences: req.summary.clone(),
                state: synapse::somad::ApprovalState::Pending,
                revision: 1,
                expires_at: crate::fs_util::format_unix_secs(crate::fs_util::now_unix_secs() + 300),
            };
            let meta = crate::store::ApprovalMeta {
                target_bot_slug: self.bot_slug.clone(),
                payload_sha256: payload_digest,
                policy_generation: policy.policy_generation,
                required_approver_circles: Vec::new(),
                held_run: None,
                approved_by: None,
                approved_at: None,
                thread_id: self.thread_id,
                bound_roster_revision: self.bound_roster_revision,
                initiator_principal_id: self.initiator_principal_id,
                require_distinct_approver: self.require_distinct_approver,
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.node
                .approval_waiters
                .lock()
                .await
                .insert(approval_id, tx);
            {
                let mut store = self.node.store.write().await;
                let _ = store.create_approval(record, meta);
                for evt in store.drain_broadcasts() {
                    let _ = self.node.events_tx.send(evt);
                }
            }
            let approval_step_id = self.run_id.map(|rid| {
                Uuid::new_v5(&rid.as_uuid(), format!("approval:{approval_id}").as_bytes())
            });
            if let (Some(rid), Some(step_id)) = (self.run_id, approval_step_id) {
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "soma.approval.id".to_owned(),
                    serde_json::Value::String(approval_id.to_string()),
                );
                attrs.insert(
                    "soma.approval.action".to_owned(),
                    serde_json::Value::String(req.action.clone()),
                );
                attrs.insert(
                    "gen_ai.tool.name".to_owned(),
                    serde_json::Value::String(req.tool_name.clone()),
                );
                let _ = self
                    .node
                    .trace_journal
                    .record_step_start(
                        rid,
                        step_id,
                        Some(format!("approval:{approval_id}:start")),
                        None,
                        synapse::somad::TraceStepKind::Approval,
                        &req.tool_name,
                        synapse::somad::TraceContentType::ApplicationJson,
                        synapse::somad::TraceContentType::ApplicationJson,
                        attrs,
                    )
                    .await;
            }

            let decision = tokio::select! {
                () = cancel.cancelled() => {
                    self.node.approval_waiters.lock().await.remove(&approval_id);
                    let mut store = self.node.store.write().await;
                    let _ = store.expire_approval(approval_id);
                    for evt in store.drain_broadcasts() {
                        let _ = self.node.events_tx.send(evt);
                    }
                    PermissionDecision::Cancelled
                }
                () = tokio::time::sleep(Duration::from_secs(300)) => {
                    self.node.approval_waiters.lock().await.remove(&approval_id);
                    let mut store = self.node.store.write().await;
                    let _ = store.expire_approval(approval_id);
                    for evt in store.drain_broadcasts() {
                        let _ = self.node.events_tx.send(evt);
                    }
                    PermissionDecision::Deny {
                        reason: "approval expired".to_owned(),
                    }
                }
                res = rx => {
                    match res {
                        Ok(synapse::somad::ApprovalState::Approved) => {
                            let allow_opt = req
                                .options
                                .iter()
                                .find(|o| o.kind.starts_with("allow"))
                                .map(|o| o.option_id.clone());
                            PermissionDecision::Allow { option_id: allow_opt }
                        }
                        Ok(synapse::somad::ApprovalState::Denied | synapse::somad::ApprovalState::Expired) => {
                            PermissionDecision::Deny {
                                reason: "approval denied by human".to_owned(),
                            }
                        }
                        Ok(synapse::somad::ApprovalState::Pending) | Err(_) => {
                            PermissionDecision::Cancelled
                        }
                    }
                }
            };
            if let (Some(rid), Some(step_id)) = (self.run_id, approval_step_id) {
                let (step_status, outcome_label) = match &decision {
                    PermissionDecision::Allow { .. } => {
                        (synapse::somad::TraceStepStatus::Succeeded, "allowed")
                    }
                    PermissionDecision::Deny { .. } => {
                        (synapse::somad::TraceStepStatus::Failed, "denied")
                    }
                    PermissionDecision::Cancelled => {
                        (synapse::somad::TraceStepStatus::Cancelled, "cancelled")
                    }
                };
                let mut end_attrs = BTreeMap::new();
                end_attrs.insert(
                    "soma.approval.outcome".to_owned(),
                    serde_json::Value::String(outcome_label.to_owned()),
                );
                let _ = self
                    .node
                    .trace_journal
                    .record_step_finish(
                        rid,
                        step_id,
                        Some(format!("approval:{approval_id}:finish")),
                        step_status,
                        None,
                        end_attrs,
                        Vec::new(),
                        None,
                        None,
                    )
                    .await;
            }
            decision
        })
    }
}
