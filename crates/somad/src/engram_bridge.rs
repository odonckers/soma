//! Isolated `engram` child-process supervisor and `engram-client` SDK bridge.
//!
//! Per `decision.somad_engram_isolation`, `somad` never links `crates/engram` directly.
//! Instead it speaks Synapse Wire v1 (`EngramClientFrame` / `EngramServerFrame`) over
//! Unix socket or TLS 1.3 TCP/mTLS through `engram-client`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_client::{
    ClientConfig, ClientError, DeadlineConfig, EngramClient, EngramEndpoint, ManagedEngram,
    PrimeOutcome, TlsClientConfig, doc_gateway_call, new_command_id, prime_or_degrade,
    remember_or_degrade,
};
use synapse::engram::priming::{
    PrimeAnswer, PrimeBudget, PrimeEvent, PrimeEventKind, PrimeItem, PrimeRequest,
};
use synapse::engram::{
    ApprovalAttestation as WireApprovalAttestation, DataClassification, DocScopeQuery,
    EngramRequest, EngramResponse, IntegrityTier, MemoryKind, ScopeAssertion as WireScopeAssertion,
    SensitiveTag, TaintLabel, VaultId, VaultPerm as WireVaultPerm, issuer_heartbeat_signing_bytes,
    policy_invalidation_signing_bytes,
};
use synapse::error::ErrorCode;
use synapse::ids::{
    BotId, CertFingerprint, DecisionId, HostId, MemoryId, PersonId, TurnId, WorkspaceId,
};
use synapse::somad::{EngramDocGatewayRequest, GatewayDocSummary, SomadResponse};
use synapse::visibility::{MindScope, Principal, PrincipalSubject};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::authz::{AuthPrincipal, Classification, HostSigningKey, ScopeAssertion};
use crate::config::{
    DeploymentMode, EngramConfig, PrincipalKind, SomadConfig, VaultPerm as LocalVaultPerm,
};
use crate::fs_util::{format_unix_secs, hex_encode, now_unix_secs};

/// Default early-turn priming deadline when `[engram].prime_timeout_ms` is omitted.
pub const DEFAULT_PRIME_TIMEOUT_MS: u64 = 150;

/// Input to [`EngramConnector::prime_turn`].
#[derive(Debug, Clone)]
pub struct PrimeTurnInput {
    pub bot_id: BotId,
    pub bot_slug: String,
    pub turn_id: TurnId,
    pub channel_id: Option<String>,
    pub event_kind: PrimeEventKind,
    pub event_text: String,
    pub subject_ids: Vec<String>,
    pub channel_viewers: BTreeSet<AuthPrincipal>,
    pub delegators: Vec<AuthPrincipal>,
    pub workspace_id: Option<WorkspaceId>,
    pub vault_grants: BTreeMap<String, BTreeSet<LocalVaultPerm>>,
    pub max_classification: Classification,
    pub policy_generation: u64,
    pub peer_tainted: bool,
    pub timeout_override: Option<Duration>,
    /// Optional session/audience discriminator for `StandingHashCache` (`INV-PAIR-02`).
    pub session_or_audience_key: Option<String>,
    /// When `true`, forces `standing_hash: None` so full narrowed standing instructions are primed.
    pub force_no_standing_hash: bool,
}

/// Successful priming result with assembled prompt and provenance metadata.
#[derive(Debug, Clone)]
pub struct PrimedTurnContext {
    pub decision_id: DecisionId,
    pub context_hash: String,
    pub standing_hash: String,
    pub standing_unchanged: bool,
    pub assembled_prompt: String,
    pub allowed_refs: BTreeMap<String, MemoryId>,
    pub item_counts: (usize, usize, usize),
    pub left_out: synapse::engram::priming::LeftOutCounts,
    pub taint: TaintLabel,
    pub elapsed: Duration,
}

/// Outcome of [`prime_turn_context`] (degraded never blocks dispatch, security errors fail closed).
#[derive(Debug, Clone)]
pub enum TurnPrimeOutcome {
    Primed(PrimedTurnContext),
    Degraded {
        reason: String,
        elapsed: Duration,
        assembled_prompt: String,
    },
}

/// Input to [`EngramConnector::writeback_turn`] after a harness turn completes.
#[derive(Debug, Clone)]
pub struct PostTurnWritebackInput {
    pub bot_id: BotId,
    pub bot_slug: String,
    pub turn_id: TurnId,
    pub channel_id: Option<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub channel_viewers: BTreeSet<AuthPrincipal>,
    pub delegators: Vec<AuthPrincipal>,
    pub policy_generation: u64,
    pub max_classification: Classification,
    pub taint: TaintLabel,
    pub decision_id: Option<DecisionId>,
    pub allowed_refs: BTreeMap<String, MemoryId>,
    pub reply_text: String,
}

/// Boxed future returned by [`EngramConnector::vault_list`].
pub type VaultListFuture<'a> = Pin<
    Box<
        dyn Future<Output = Result<(Uuid, Vec<synapse::engram::EngramVaultSummary>), ErrorCode>>
            + Send
            + 'a,
    >,
>;

/// Async trait abstracting the `engramd` gateway, priming, write-back, and revocation bridge.
pub trait EngramConnector: Send + Sync {
    #[allow(clippy::too_many_lines)]
    fn gateway<'a>(
        &'a self,
        req: EngramDocGatewayRequest,
        assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>>;

    /// Stateless terminology gateway forwarding to `engramd` (returns `EngramUnavailable` when offline).
    #[allow(clippy::too_many_lines)]
    fn terminology_gateway<'a>(
        &'a self,
        _req: synapse::somad::EngramTerminologyGatewayRequest,
        _assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
        Box::pin(async { Err(ErrorCode::EngramUnavailable) })
    }

    /// Detailed variant of [`terminology_gateway`] preserving the `engramd` error message.
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    fn terminology_gateway_detailed<'a>(
        &'a self,
        req: synapse::somad::EngramTerminologyGatewayRequest,
        assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, (ErrorCode, String)>> + Send + 'a>> {
        Box::pin(async move {
            self.terminology_gateway(req, assertion).await.map_err(|c| {
                (
                    c,
                    "engram terminology gateway unavailable or refused".to_owned(),
                )
            })
        })
    }

    fn invalidate_policy_generation<'a>(
        &'a self,
        issuer: HostId,
        min_generation: u64,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

    /// Queries authorized Vault metadata descriptors from `engramd` (never exposes host paths).
    fn vault_list(&self, _assertion: ScopeAssertion) -> VaultListFuture<'_> {
        Box::pin(async { Err(ErrorCode::EngramUnavailable) })
    }

    /// Returns whether this connector is disabled (used to distinguish `disabled` from `unavailable`).
    fn is_disabled(&self) -> bool {
        false
    }

    /// Early-turn priming via `engram-client`. Default returns degraded so offline mocks stay concise.
    #[allow(clippy::too_many_lines)]
    fn prime_turn<'a>(
        &'a self,
        input: PrimeTurnInput,
    ) -> Pin<Box<dyn Future<Output = Result<TurnPrimeOutcome, ClientError>> + Send + 'a>> {
        let prompt = input.event_text;
        Box::pin(async move {
            Ok(TurnPrimeOutcome::Degraded {
                reason: "engram priming unavailable".to_owned(),
                elapsed: Duration::ZERO,
                assembled_prompt: prompt,
            })
        })
    }

    /// Post-turn episode write-back and spaced-use reinforcement (best-effort, non-blocking on offline).
    fn writeback_turn<'a>(
        &'a self,
        _input: PostTurnWritebackInput,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, ClientError>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// Offline connector used when `--no-engram` / `mode = "disabled"` is configured.
#[derive(Debug, Default)]
pub struct DisabledEngramConnector;

impl EngramConnector for DisabledEngramConnector {
    #[allow(clippy::too_many_lines)]
    fn gateway<'a>(
        &'a self,
        _req: EngramDocGatewayRequest,
        _assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
        Box::pin(async { Err(ErrorCode::EngramUnavailable) })
    }

    fn invalidate_policy_generation<'a>(
        &'a self,
        _issuer: HostId,
        _min_generation: u64,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async { false })
    }

    fn is_disabled(&self) -> bool {
        true
    }

    #[allow(clippy::too_many_lines)]
    fn prime_turn<'a>(
        &'a self,
        input: PrimeTurnInput,
    ) -> Pin<Box<dyn Future<Output = Result<TurnPrimeOutcome, ClientError>> + Send + 'a>> {
        let prompt = input.event_text;
        Box::pin(async move {
            Ok(TurnPrimeOutcome::Degraded {
                reason: "engram mode is disabled".to_owned(),
                elapsed: Duration::ZERO,
                assembled_prompt: prompt,
            })
        })
    }
}

/// Vault ID resolution map built from `[engram.vault_ids]` and optional local `engram.toml`.
#[derive(Debug, Clone, Default)]
pub struct VaultIdResolver {
    host_id: Uuid,
    overrides: BTreeMap<String, Uuid>,
    local_config_vaults: BTreeMap<String, Uuid>,
}

impl VaultIdResolver {
    pub fn new(
        host_id: Uuid,
        overrides: BTreeMap<String, Uuid>,
        engram_toml_path: Option<&Path>,
    ) -> Self {
        let local_config_vaults = engram_toml_path
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|raw| parse_engram_toml_vault_ids(&raw))
            .unwrap_or_default();
        Self {
            host_id,
            overrides,
            local_config_vaults,
        }
    }

    /// Resolves a `somad` vault reference (`"vault:<uuid>"`, `"vault:mind-<bot_uuid>"`,
    /// `"vault:<slug>"`) deterministically to a [`VaultId`]:
    /// 1. Direct UUID if `<rest>` parses as `Uuid`;
    /// 2. Explicit `[engram.vault_ids].<slug>` override;
    /// 3. Parsed `[vaults.<slug>].id` from local `engram.toml`;
    /// 4. Deterministic `Uuid::new_v5(&host_id, format!("vault:{rest}").as_bytes())`.
    pub fn resolve(&self, vault_ref: &str) -> VaultId {
        let rest = vault_ref.strip_prefix("vault:").unwrap_or(vault_ref);
        if let Ok(uuid) = Uuid::parse_str(rest) {
            return VaultId::from_uuid(uuid);
        }
        if let Some(&uuid) = self.overrides.get(rest) {
            return VaultId::from_uuid(uuid);
        }
        if let Some(&uuid) = self.local_config_vaults.get(rest) {
            return VaultId::from_uuid(uuid);
        }
        VaultId::from_uuid(Uuid::new_v5(
            &self.host_id,
            format!("vault:{rest}").as_bytes(),
        ))
    }
}

fn parse_engram_toml_vault_ids(raw: &str) -> BTreeMap<String, Uuid> {
    let mut out = BTreeMap::new();
    let Ok(val) = toml::from_str::<toml::Value>(raw) else {
        return out;
    };
    let Some(vaults) = val.get("vaults").and_then(toml::Value::as_table) else {
        return out;
    };
    for (slug, entry) in vaults {
        if let Some(id_str) = entry.get("id").and_then(toml::Value::as_str)
            && let Ok(uuid) = Uuid::parse_str(id_str)
        {
            out.insert(slug.clone(), uuid);
        }
    }
    out
}

type StandingHashCache = BTreeMap<(HostId, BotId, Option<String>, String), String>;

/// Real `engram-client` SDK bridge supporting Unix socket and TLS 1.3 mTLS TCP endpoints.
pub struct WireEngramConnector {
    client_config: ClientConfig,
    issuer_host_id: HostId,
    signing_key: HostSigningKey,
    vault_resolver: VaultIdResolver,
    prime_timeout: Duration,
    prime_budget: PrimeBudget,
    /// Cached connected `EngramClient` (lazily reconnected after disconnect/restart).
    client: Mutex<Option<EngramClient>>,
    /// Per-`(host_id, bot_id, channel_id)` last standing layer SHA-256 hash.
    standing_hashes: Mutex<StandingHashCache>,
    /// Tracks the latest policy generation known by this connector.
    latest_generation: Mutex<u64>,
}

impl WireEngramConnector {
    /// Builds a Unix-socket bridge using `engram-client`.
    pub fn new(
        socket_path: PathBuf,
        issuer_host_id: HostId,
        signing_key: HostSigningKey,
        engram_cfg: &EngramConfig,
        engram_toml_path: Option<&Path>,
    ) -> Self {
        let prime_timeout = Duration::from_millis(
            engram_cfg
                .prime_timeout_ms
                .unwrap_or(DEFAULT_PRIME_TIMEOUT_MS),
        );
        let mut client_config = ClientConfig::unix(socket_path);
        client_config.deadlines = DeadlineConfig {
            unix_connect: prime_timeout.max(Duration::from_millis(100)),
            tcp_connect: Duration::from_secs(2),
            handshake: Duration::from_secs(1),
            prime: prime_timeout,
            rpc: Duration::from_secs(3),
        };
        let vault_resolver = VaultIdResolver::new(
            issuer_host_id.as_uuid(),
            engram_cfg.vault_ids.clone(),
            engram_toml_path,
        );
        let prime_budget = engram_cfg.prime_budget.map_or_else(
            PrimeBudget::default,
            crate::config::PrimeBudgetConfig::to_wire,
        );
        Self {
            client_config,
            issuer_host_id,
            signing_key,
            vault_resolver,
            prime_timeout,
            prime_budget,
            client: Mutex::new(None),
            standing_hashes: Mutex::new(BTreeMap::new()),
            latest_generation: Mutex::new(1),
        }
    }

    /// Builds a remote TCP/TLS 1.3 (optional mTLS + leaf pin) bridge using `engram-client`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_tcp_tls(
        addr: String,
        server_name: String,
        tls: TlsClientConfig,
        issuer_host_id: HostId,
        signing_key: HostSigningKey,
        engram_cfg: &EngramConfig,
        engram_toml_path: Option<&Path>,
    ) -> Self {
        let prime_timeout = Duration::from_millis(
            engram_cfg
                .prime_timeout_ms
                .unwrap_or(DEFAULT_PRIME_TIMEOUT_MS),
        );
        let client_config = ClientConfig {
            endpoint: EngramEndpoint::TcpTls {
                addr,
                server_name,
                tls,
            },
            client_name: engram_client::CLIENT_NAME.to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            auth: None,
            deadlines: DeadlineConfig {
                unix_connect: prime_timeout.max(Duration::from_millis(100)),
                tcp_connect: Duration::from_secs(2),
                handshake: Duration::from_secs(1),
                prime: prime_timeout,
                rpc: Duration::from_secs(3),
            },
        };
        let vault_resolver = VaultIdResolver::new(
            issuer_host_id.as_uuid(),
            engram_cfg.vault_ids.clone(),
            engram_toml_path,
        );
        let prime_budget = engram_cfg.prime_budget.map_or_else(
            PrimeBudget::default,
            crate::config::PrimeBudgetConfig::to_wire,
        );
        Self {
            client_config,
            issuer_host_id,
            signing_key,
            vault_resolver,
            prime_timeout,
            prime_budget,
            client: Mutex::new(None),
            standing_hashes: Mutex::new(BTreeMap::new()),
            latest_generation: Mutex::new(1),
        }
    }

    /// Parses a hex fingerprint string into [`CertFingerprint`].
    pub fn parse_cert_fingerprint(raw: &str) -> Result<CertFingerprint, String> {
        CertFingerprint::parse(raw.trim()).map_err(|e| format!("invalid TLS fingerprint: {e}"))
    }

    fn issuer_pubkey_hex(&self) -> String {
        hex_encode(self.signing_key.verifying_key().as_bytes())
    }

    fn mint_wire_assertion_from_local(&self, local: &ScopeAssertion) -> WireScopeAssertion {
        let actor = auth_principal_to_wire(&local.actor);
        let delegators = local
            .delegators
            .iter()
            .map(auth_principal_to_wire)
            .collect();
        let channel_viewers = local
            .channel_viewers
            .iter()
            .map(|id| {
                if local.actor.kind == PrincipalKind::Bot && *id == local.actor.id {
                    format!("bot:{id}")
                } else {
                    format!("person:{id}")
                }
            })
            .collect();
        let mut vault_grants = BTreeMap::new();
        for (vref, perms) in &local.vault_grants {
            let vid = self.vault_resolver.resolve(vref);
            let wperms: BTreeSet<WireVaultPerm> =
                perms.iter().copied().map(local_perm_to_wire).collect();
            vault_grants.insert(vid, wperms);
        }
        let max_classification = local_classification_to_wire(local.max_classification);
        let issuer_pubkey = self.issuer_pubkey_hex();
        let approval = local.approval.as_ref().map(|a| {
            let mut att = WireApprovalAttestation {
                approval_id: a.approval_id,
                approver_principal_id: format!("person:{}", a.approver_principal_id),
                gate: "approval".to_owned(),
                payload_sha256: a.payload_sha256.clone(),
                approved_at: a.approved_at.clone(),
                reason: None,
                issuer_host_id: local.issuer_host_id,
                issuer_pubkey: issuer_pubkey.clone(),
                ed25519_sig: String::new(),
            };
            let sig = self.signing_key.sign(&att.canonical_signing_bytes());
            att.ed25519_sig = hex_encode(&sig);
            att
        });
        let mut wire = WireScopeAssertion {
            assertion_id: local.assertion_id,
            issuer_host_id: local.issuer_host_id,
            issuer_pubkey,
            turn_id: TurnId::from_uuid(local.turn_id),
            actor,
            delegators,
            channel_viewers,
            workspace_id: local.workspace_id,
            vault_grants,
            max_classification,
            policy_generation: local.policy_generation,
            issued_at: local.issued_at.clone(),
            expires_at: local.expires_at.clone(),
            taint: local.taint.clone(),
            approval,
            ed25519_sig: String::new(),
        };
        let sig = self.signing_key.sign(&wire.canonical_signing_bytes());
        wire.ed25519_sig = hex_encode(&sig);
        wire
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_bot_wire_assertion(
        &self,
        bot_id: BotId,
        turn_id: TurnId,
        delegators: &[AuthPrincipal],
        channel_viewers: &BTreeSet<AuthPrincipal>,
        workspace_id: Option<WorkspaceId>,
        vault_grants: &BTreeMap<String, BTreeSet<LocalVaultPerm>>,
        max_classification: Classification,
        policy_generation: u64,
        taint: Option<TaintLabel>,
    ) -> WireScopeAssertion {
        let now = now_unix_secs();
        let issuer_pubkey = self.issuer_pubkey_hex();
        let mut w_vaults = BTreeMap::new();
        for (vref, perms) in vault_grants {
            let vid = self.vault_resolver.resolve(vref);
            let wperms: BTreeSet<WireVaultPerm> =
                perms.iter().copied().map(local_perm_to_wire).collect();
            w_vaults.insert(vid, wperms);
        }
        let local_host = self.issuer_host_id.as_uuid();
        let viewers: BTreeSet<String> = channel_viewers
            .iter()
            .map(|p| format_viewer_id(local_host, p))
            .collect();
        let mut wire = WireScopeAssertion {
            assertion_id: Uuid::now_v7(),
            issuer_host_id: self.issuer_host_id,
            issuer_pubkey,
            turn_id,
            actor: Principal {
                subject: PrincipalSubject::Bot { id: bot_id },
                display_name: None,
            },
            delegators: delegators.iter().map(auth_principal_to_wire).collect(),
            channel_viewers: viewers,
            workspace_id,
            vault_grants: w_vaults,
            max_classification: local_classification_to_wire(max_classification),
            policy_generation,
            issued_at: format_unix_secs(now),
            expires_at: format_unix_secs(now + 30),
            taint,
            approval: None,
            ed25519_sig: String::new(),
        };
        let sig = self.signing_key.sign(&wire.canonical_signing_bytes());
        wire.ed25519_sig = hex_encode(&sig);
        wire
    }

    async fn send_heartbeat(
        &self,
        client: &EngramClient,
        generation: u64,
    ) -> Result<(), ClientError> {
        let issued_at = format_unix_secs(now_unix_secs());
        let pubkey_hex = self.issuer_pubkey_hex();
        let bytes = issuer_heartbeat_signing_bytes(
            &self.issuer_host_id,
            &pubkey_hex,
            generation,
            &issued_at,
        );
        let sig = hex_encode(&self.signing_key.sign(&bytes));
        let _ = client
            .issuer_heartbeat(self.issuer_host_id, pubkey_hex, generation, issued_at, sig)
            .await?;
        Ok(())
    }

    async fn ensure_connected(&self, generation: u64) -> Result<EngramClient, ClientError> {
        {
            let mut gen_guard = self.latest_generation.lock().await;
            if generation > *gen_guard {
                *gen_guard = generation;
            }
        }
        let existing = self.client.lock().await.clone();
        if let Some(c) = existing {
            return Ok(c);
        }
        let client = EngramClient::connect(self.client_config.clone()).await?;
        // Establish issuer epoch freshness immediately after connect/reconnect.
        let _ = self.send_heartbeat(&client, generation).await;
        *self.client.lock().await = Some(client.clone());
        Ok(client)
    }

    async fn invalidate_cached_client(&self) {
        *self.client.lock().await = None;
    }

    async fn ensure_connected_with_deadline(
        &self,
        generation: u64,
        deadline: Instant,
    ) -> Result<EngramClient, ClientError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ClientError::Timeout {
                operation: "prime_connect",
                elapsed_ms: u64::try_from(self.prime_timeout.as_millis()).unwrap_or(u64::MAX),
            });
        }
        match tokio::time::timeout(remaining, self.ensure_connected(generation)).await {
            Ok(res) => res,
            Err(_) => Err(ClientError::Timeout {
                operation: "prime_connect",
                elapsed_ms: u64::try_from(self.prime_timeout.as_millis()).unwrap_or(u64::MAX),
            }),
        }
    }
}

impl EngramConnector for WireEngramConnector {
    #[allow(clippy::too_many_lines)]
    fn gateway<'a>(
        &'a self,
        req: EngramDocGatewayRequest,
        assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
        Box::pin(async move {
            let wire_assertion = self.mint_wire_assertion_from_local(&assertion);
            let client = match self.ensure_connected(assertion.policy_generation).await {
                Ok(c) => c,
                Err(err) if err.is_degradable() => return Err(ErrorCode::EngramUnavailable),
                Err(ClientError::Server(f)) => return Err(f.code),
                Err(_) => return Err(ErrorCode::EngramUnavailable),
            };
            let engram_req = match req {
                EngramDocGatewayRequest::ListMounts => EngramRequest::MountList,
                EngramDocGatewayRequest::GetDoc {
                    doc_id,
                    workspace_id,
                    ..
                } => EngramRequest::DocGet {
                    doc_id,
                    active_workspace: workspace_id,
                },
                EngramDocGatewayRequest::ListDocs {
                    workspace_id,
                    mount_id,
                    prefix,
                    ..
                } => {
                    let query = match (mount_id, workspace_id) {
                        (Some(mid), _) => DocScopeQuery::Mounted {
                            mount_id: mid,
                            prefix,
                        },
                        (None, Some(wid)) => DocScopeQuery::Workspace {
                            workspace_id: wid,
                            folder_id: None,
                        },
                        (None, None) => DocScopeQuery::AllAccessible { workspace_id: None },
                    };
                    EngramRequest::DocList { query }
                }
                EngramDocGatewayRequest::SearchDocs {
                    query,
                    workspace_id,
                    limit,
                    ..
                } => EngramRequest::DocSearch {
                    scope: DocScopeQuery::AllAccessible { workspace_id },
                    query,
                    limit,
                },
            };

            let resp =
                match doc_gateway_call(Some(&client), engram_req.clone(), Some(&wire_assertion))
                    .await
                {
                    Err(ClientError::Server(ref f))
                        if matches!(
                            f.code,
                            ErrorCode::Unavailable | ErrorCode::EngramUnavailable
                        ) && f.message.contains("freshness") =>
                    {
                        let _ = self
                            .send_heartbeat(&client, assertion.policy_generation)
                            .await;
                        doc_gateway_call(Some(&client), engram_req, Some(&wire_assertion)).await
                    }
                    Err(ref err) if err.is_degradable() => {
                        self.invalidate_cached_client().await;
                        Err(ClientError::Server(synapse::error::ErrorFrame::connection(
                            ErrorCode::EngramUnavailable,
                            err.to_string(),
                        )))
                    }
                    other => other,
                }
                .map_err(|err| match err {
                    ClientError::Server(f) => f.code,
                    ClientError::Tls(_) => ErrorCode::Unauthenticated,
                    ClientError::Protocol(_) => ErrorCode::Malformed,
                    _ => ErrorCode::EngramUnavailable,
                })?;

            let mut evaluated_epochs = BTreeMap::new();
            evaluated_epochs.insert(assertion.issuer_host_id, assertion.policy_generation);
            let host_id = assertion.issuer_host_id;
            match resp {
                EngramResponse::Mounts { mounts } => Ok(SomadResponse::GatewayMounts {
                    mount_ids: mounts.into_iter().map(|m| m.mount_id).collect(),
                    evaluated_epochs,
                }),
                EngramResponse::Doc { doc } => Ok(SomadResponse::GatewayDocs {
                    docs: vec![GatewayDocSummary {
                        doc_id: doc.doc_id,
                        scope: doc.scope,
                        title: doc.title,
                        revision: doc.revision,
                        updated_at: doc.updated_at,
                        host_id: Some(host_id),
                        vault_id: None,
                        read_only: None,
                        effective_perms: None,
                    }],
                    evaluated_epochs,
                }),
                EngramResponse::DocSummaries { docs } => Ok(SomadResponse::GatewayDocs {
                    docs: docs
                        .into_iter()
                        .map(|d| GatewayDocSummary {
                            doc_id: d.doc_id,
                            scope: d.scope,
                            title: d.title,
                            revision: d.revision,
                            updated_at: d.updated_at,
                            host_id: Some(host_id),
                            vault_id: None,
                            read_only: None,
                            effective_perms: None,
                        })
                        .collect(),
                    evaluated_epochs,
                }),
                EngramResponse::DocSearchHits { hits } => Ok(SomadResponse::GatewayDocs {
                    docs: hits
                        .into_iter()
                        .map(|h| GatewayDocSummary {
                            doc_id: h.summary.doc_id,
                            scope: h.summary.scope,
                            title: h.summary.title,
                            revision: h.summary.revision,
                            updated_at: h.summary.updated_at,
                            host_id: Some(host_id),
                            vault_id: None,
                            read_only: None,
                            effective_perms: None,
                        })
                        .collect(),
                    evaluated_epochs,
                }),
                _ => Err(ErrorCode::Malformed),
            }
        })
    }

    fn vault_list(&self, assertion: ScopeAssertion) -> VaultListFuture<'_> {
        Box::pin(async move {
            let wire_assertion = self.mint_wire_assertion_from_local(&assertion);
            let client = match self.ensure_connected(assertion.policy_generation).await {
                Ok(c) => c,
                Err(err) if err.is_degradable() => return Err(ErrorCode::EngramUnavailable),
                Err(ClientError::Server(f)) => return Err(f.code),
                Err(_) => return Err(ErrorCode::EngramUnavailable),
            };
            let resp = match client.vault_list(Some(&wire_assertion)).await {
                Err(ClientError::Server(ref f))
                    if matches!(
                        f.code,
                        ErrorCode::Unavailable | ErrorCode::EngramUnavailable
                    ) && f.message.contains("freshness") =>
                {
                    let _ = self
                        .send_heartbeat(&client, assertion.policy_generation)
                        .await;
                    client.vault_list(Some(&wire_assertion)).await
                }
                Err(ref err) if err.is_degradable() => {
                    self.invalidate_cached_client().await;
                    return Err(ErrorCode::EngramUnavailable);
                }
                other => other,
            };
            resp.map_err(|err| match err {
                ClientError::Server(f) => f.code,
                ClientError::Tls(_) => ErrorCode::Unauthenticated,
                ClientError::Protocol(_) => ErrorCode::Malformed,
                _ => ErrorCode::EngramUnavailable,
            })
        })
    }

    #[allow(clippy::too_many_lines)]
    fn terminology_gateway<'a>(
        &'a self,
        req: synapse::somad::EngramTerminologyGatewayRequest,
        assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
        Box::pin(async move {
            self.terminology_gateway_detailed(req, assertion)
                .await
                .map_err(|(c, _)| c)
        })
    }

    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    fn terminology_gateway_detailed<'a>(
        &'a self,
        req: synapse::somad::EngramTerminologyGatewayRequest,
        assertion: ScopeAssertion,
    ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, (ErrorCode, String)>> + Send + 'a>> {
        Box::pin(async move {
            let wire_assertion = self.mint_wire_assertion_from_local(&assertion);
            let client = match self.ensure_connected(assertion.policy_generation).await {
                Ok(c) => c,
                Err(err) if err.is_degradable() => {
                    return Err((ErrorCode::EngramUnavailable, err.to_string()));
                }
                Err(ClientError::Server(f)) => return Err((f.code, f.message)),
                Err(e) => return Err((ErrorCode::EngramUnavailable, e.to_string())),
            };
            match req {
                synapse::somad::EngramTerminologyGatewayRequest::LookupTerm {
                    term,
                    workspace_id,
                    vault_id,
                    term_id,
                    include_shadowed,
                    profile_id: _,
                } => {
                    let (effective, shadowed) = client
                        .lookup_term(
                            &wire_assertion,
                            term,
                            workspace_id,
                            vault_id,
                            term_id,
                            include_shadowed,
                        )
                        .await
                        .map_err(|e| match e {
                            ClientError::Server(f) => (f.code, f.message),
                            e if e.is_degradable() => (ErrorCode::EngramUnavailable, e.to_string()),
                            e => (ErrorCode::Internal, e.to_string()),
                        })?;
                    Ok(SomadResponse::GatewayTermLookup {
                        effective,
                        shadowed,
                    })
                }
                synapse::somad::EngramTerminologyGatewayRequest::ListTerminology {
                    vault_id,
                    tier,
                    workspace_id,
                    query,
                    include_candidates,
                    cursor,
                    limit,
                    profile_id: _,
                } => {
                    let (items, conflicts, next_cursor) = client
                        .list_terminology(
                            &wire_assertion,
                            vault_id,
                            tier,
                            workspace_id,
                            query,
                            include_candidates,
                            cursor,
                            limit,
                        )
                        .await
                        .map_err(|e| match e {
                            ClientError::Server(f) => (f.code, f.message),
                            e if e.is_degradable() => (ErrorCode::EngramUnavailable, e.to_string()),
                            e => (ErrorCode::Internal, e.to_string()),
                        })?;
                    Ok(SomadResponse::GatewayTerminologyList {
                        items,
                        conflicts,
                        next_cursor,
                    })
                }
                synapse::somad::EngramTerminologyGatewayRequest::UpsertTerm {
                    command_id,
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
                    approval_id: _,
                    profile_id: _,
                } => {
                    let (record, status) = client
                        .upsert_term(
                            &wire_assertion,
                            command_id,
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
                        )
                        .await
                        .map_err(|e| match e {
                            ClientError::Server(f) => (f.code, f.message),
                            e if e.is_degradable() => (ErrorCode::EngramUnavailable, e.to_string()),
                            e => (ErrorCode::Internal, e.to_string()),
                        })?;
                    Ok(SomadResponse::GatewayTermUpserted { record, status })
                }
            }
        })
    }

    fn invalidate_policy_generation<'a>(
        &'a self,
        issuer: HostId,
        min_generation: u64,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            let Ok(client) = self.ensure_connected(min_generation).await else {
                return false;
            };
            let issued_at = format_unix_secs(now_unix_secs());
            let pubkey_hex = self.issuer_pubkey_hex();
            let bytes =
                policy_invalidation_signing_bytes(&issuer, &pubkey_hex, min_generation, &issued_at);
            let sig = hex_encode(&self.signing_key.sign(&bytes));
            if let Ok(acked) = client
                .invalidate_policy_generation(issuer, pubkey_hex, min_generation, issued_at, sig)
                .await
            {
                acked >= min_generation
            } else {
                self.invalidate_cached_client().await;
                false
            }
        })
    }

    #[allow(clippy::too_many_lines)]
    fn prime_turn<'a>(
        &'a self,
        input: PrimeTurnInput,
    ) -> Pin<Box<dyn Future<Output = Result<TurnPrimeOutcome, ClientError>> + Send + 'a>> {
        Box::pin(async move {
            let start = Instant::now();
            let total_timeout = input.timeout_override.unwrap_or(self.prime_timeout);
            let deadline = start + total_timeout;

            let client = match self
                .ensure_connected_with_deadline(input.policy_generation, deadline)
                .await
            {
                Ok(c) => c,
                Err(err) if err.is_degradable() => {
                    return Ok(TurnPrimeOutcome::Degraded {
                        reason: err.to_string(),
                        elapsed: start.elapsed(),
                        assembled_prompt: input.event_text,
                    });
                }
                Err(err) => return Err(err),
            };

            let local_host = self.issuer_host_id.as_uuid();
            let session_key = input.session_or_audience_key.clone().unwrap_or_default();
            let cache_key = (
                self.issuer_host_id,
                input.bot_id,
                input.channel_id.clone(),
                session_key,
            );
            let cached_standing_hash = if input.force_no_standing_hash {
                None
            } else {
                self.standing_hashes.lock().await.get(&cache_key).cloned()
            };

            let mut sensitive_tags = BTreeSet::new();
            if input.peer_tainted {
                sensitive_tags.insert(SensitiveTag::PeerTainted);
            }
            let base_taint = TaintLabel {
                conf_audience: input
                    .channel_viewers
                    .iter()
                    .map(|p| format_viewer_id(local_host, p))
                    .collect(),
                integrity_tier: IntegrityTier::T1VerifiedHuman,
                sensitive_tags,
            };

            let mut vault_grants = input.vault_grants.clone();
            vault_grants
                .entry(format!("vault:mind-{}", input.bot_id))
                .or_insert_with(|| {
                    [
                        LocalVaultPerm::Read,
                        LocalVaultPerm::Prime,
                        LocalVaultPerm::Write,
                    ]
                    .into_iter()
                    .collect()
                });

            let wire_assertion = self.mint_bot_wire_assertion(
                input.bot_id,
                input.turn_id,
                &input.delegators,
                &input.channel_viewers,
                input.workspace_id,
                &vault_grants,
                input.max_classification,
                input.policy_generation,
                Some(base_taint.clone()),
            );

            let clamped_event_text: String = input.event_text.chars().take(20_000).collect();
            let req = PrimeRequest {
                channel_id: input.channel_id.clone(),
                event: PrimeEvent {
                    kind: input.event_kind,
                    text: if clamped_event_text.is_empty() {
                        "turn".to_owned()
                    } else {
                        clamped_event_text
                    },
                    subject_ids: input.subject_ids,
                },
                budget: self.prime_budget,
                standing_hash: cached_standing_hash,
            };

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(TurnPrimeOutcome::Degraded {
                    reason: "prime deadline expired before RPC".to_owned(),
                    elapsed: start.elapsed(),
                    assembled_prompt: input.event_text,
                });
            }

            let outcome = match prime_or_degrade(
                Some(&client),
                req.clone(),
                Some(&wire_assertion),
                Some(remaining),
            )
            .await?
            {
                PrimeOutcome::Degraded { reason, .. } if reason.contains("freshness") => {
                    let hb_rem = deadline.saturating_duration_since(Instant::now());
                    if hb_rem.is_zero() {
                        PrimeOutcome::Degraded {
                            reason,
                            elapsed: start.elapsed(),
                        }
                    } else {
                        let _ = tokio::time::timeout(
                            hb_rem,
                            self.send_heartbeat(&client, input.policy_generation),
                        )
                        .await;
                        let retry_rem = deadline.saturating_duration_since(Instant::now());
                        if retry_rem.is_zero() {
                            PrimeOutcome::Degraded {
                                reason: "prime deadline expired during heartbeat retry".to_owned(),
                                elapsed: start.elapsed(),
                            }
                        } else {
                            prime_or_degrade(
                                Some(&client),
                                req,
                                Some(&wire_assertion),
                                Some(retry_rem),
                            )
                            .await?
                        }
                    }
                }
                other => other,
            };

            match outcome {
                PrimeOutcome::Primed(ans) => {
                    self.standing_hashes
                        .lock()
                        .await
                        .insert(cache_key, ans.standing.hash.clone());
                    let assembled_prompt = assemble_primed_prompt(&ans, &input.event_text);
                    let allowed_refs = collect_allowed_refs(&ans);
                    let standing_count = ans.standing.items.as_ref().map_or(0, Vec::len);
                    let cued_count = ans.cued.items.len();
                    let recent_count = ans.recent.items.len();
                    let taint = attenuate_taint_from_prime(base_taint, &ans);
                    Ok(TurnPrimeOutcome::Primed(PrimedTurnContext {
                        decision_id: ans.decision_id,
                        context_hash: ans.context_hash,
                        standing_hash: ans.standing.hash,
                        standing_unchanged: ans.standing.unchanged,
                        assembled_prompt,
                        allowed_refs,
                        item_counts: (standing_count, cued_count, recent_count),
                        left_out: ans.left_out,
                        taint,
                        elapsed: start.elapsed(),
                    }))
                }
                PrimeOutcome::Degraded { reason, .. } => {
                    if reason.contains("transport") || reason.contains("closed") {
                        self.invalidate_cached_client().await;
                    }
                    Ok(TurnPrimeOutcome::Degraded {
                        reason,
                        elapsed: start.elapsed(),
                        assembled_prompt: input.event_text,
                    })
                }
            }
        })
    }

    fn writeback_turn<'a>(
        &'a self,
        input: PostTurnWritebackInput,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, ClientError>> + Send + 'a>> {
        Box::pin(async move {
            let allowed_set: BTreeSet<String> = input.allowed_refs.keys().cloned().collect();
            let cited_refs =
                synapse::engram::priming::parse_memories_used(&input.reply_text, &allowed_set);

            // Skip auto-capture if peer-tainted or reply looks like secret material.
            if input
                .taint
                .sensitive_tags
                .contains(&SensitiveTag::PeerTainted)
                || contains_secret_material(&input.reply_text)
            {
                return Ok(cited_refs);
            }

            let client = match self.ensure_connected(input.policy_generation).await {
                Ok(c) => c,
                Err(err) if err.is_degradable() => return Ok(cited_refs),
                Err(err) => return Err(err),
            };

            let mind_vault_ref = format!("vault:mind-{}", input.bot_id);
            let mind_vault_id = self.vault_resolver.resolve(&mind_vault_ref);
            let mut vault_grants = BTreeMap::new();
            vault_grants.insert(
                mind_vault_ref,
                [
                    LocalVaultPerm::Read,
                    LocalVaultPerm::Prime,
                    LocalVaultPerm::Write,
                ]
                .into_iter()
                .collect(),
            );
            let wire_assertion = self.mint_bot_wire_assertion(
                input.bot_id,
                input.turn_id,
                &input.delegators,
                &input.channel_viewers,
                input.workspace_id,
                &vault_grants,
                input.max_classification,
                input.policy_generation,
                Some(input.taint.clone()),
            );

            let mut payload = BTreeMap::new();
            if let Some(did) = input.decision_id {
                payload.insert("prime".to_owned(), did.to_string());
            }
            if !cited_refs.is_empty() {
                payload.insert("cited".to_owned(), cited_refs.join(","));
            }

            let summary: String = input.reply_text.chars().take(1_000).collect();
            let remember_req = EngramRequest::Remember {
                command_id: new_command_id(),
                kind: MemoryKind::Episode,
                mind: MindScope::Agent {
                    id: input.bot_id.to_string(),
                },
                content: summary,
                source_type: "turn_reply".to_owned(),
                source_trust: "agent".to_owned(),
                valid_to: None,
                payload,
                vault_id: Some(mind_vault_id),
                channel_id: input.channel_id.clone(),
                subject_ids: Vec::new(),
                cues: synapse::engram::MemoryCues::default(),
                outcome_signals: Vec::new(),
                triggers: Vec::new(),
                derived_from: Vec::new(),
                classification: Some(local_classification_to_wire(input.max_classification)),
            };
            let _ = remember_or_degrade(Some(&client), remember_req, Some(&wire_assertion)).await?;

            // Best-effort spaced-use reinforcement for cited memory IDs.
            let cited_ids: Vec<MemoryId> = cited_refs
                .iter()
                .filter_map(|r| input.allowed_refs.get(r).copied())
                .collect();
            if !cited_ids.is_empty() {
                let _ = client
                    .call(
                        EngramRequest::RecordSpacedUse {
                            command_id: new_command_id(),
                            ids: cited_ids,
                        },
                        Some(&wire_assertion),
                    )
                    .await;
            }
            Ok(cited_refs)
        })
    }
}

/// Top-level helper executing early-turn priming with single monotonic deadline and graceful degradation.
///
/// **AEL verifier (`early_turn_priming_degradation`):** Degrades cleanly on offline/timeout
/// without substituting stale memories; hard security/protocol errors propagate as `Err`.
pub async fn prime_turn_context(
    connector: &dyn EngramConnector,
    input: PrimeTurnInput,
) -> Result<TurnPrimeOutcome, ClientError> {
    connector.prime_turn(input).await
}

/// Assembles the harness prompt strictly per `Priming H2` & `H3` and `SOMA-SPEC-TERMINOLOGY` §4.3:
/// non-empty `standing`, `cued`, and `recent` `<memories>` blocks, `<terminology>` reference
/// definitions, citation instruction (only when at least one `<memories>` layer is non-empty),
/// and the user/issue prompt **last**.
pub fn assemble_primed_prompt(ans: &PrimeAnswer, user_prompt: &str) -> String {
    let mut sections: Vec<String> = Vec::new();
    let mut has_memories = false;
    if let Some(ref st) = ans.standing.text
        && !st.trim().is_empty()
    {
        sections.push(st.trim().to_owned());
        has_memories = true;
    }
    if !ans.cued.text.trim().is_empty() {
        sections.push(ans.cued.text.trim().to_owned());
        has_memories = true;
    }
    if !ans.recent.text.trim().is_empty() {
        sections.push(ans.recent.text.trim().to_owned());
        has_memories = true;
    }
    if !ans.terminology.text.trim().is_empty() {
        sections.push(ans.terminology.text.trim().to_owned());
    }
    if sections.is_empty() {
        return user_prompt.to_owned();
    }
    if has_memories {
        sections.push(
            "If any memory above informed your answer, end with a single line: Memories used: <ref>, ..."
                .to_owned(),
        );
    }
    sections.push(user_prompt.to_owned());
    sections.join("\n\n")
}

fn collect_allowed_refs(ans: &PrimeAnswer) -> BTreeMap<String, MemoryId> {
    let mut out = BTreeMap::new();
    let mut insert = |items: &[PrimeItem]| {
        for item in items {
            out.insert(item.ref_id.to_ascii_lowercase(), item.id);
        }
    };
    if let Some(ref items) = ans.standing.items {
        insert(items);
    }
    insert(&ans.cued.items);
    insert(&ans.recent.items);
    out
}

pub fn attenuate_taint_from_prime(mut base: TaintLabel, ans: &PrimeAnswer) -> TaintLabel {
    let mut observe = |items: &[PrimeItem]| {
        for item in items {
            let tier = match item.source.source_trust.as_str() {
                "operator" => IntegrityTier::T0Operator,
                "human" | "verified_human" => IntegrityTier::T1VerifiedHuman,
                "agent" | "bot" => IntegrityTier::T2Agent,
                "tool" | "doc" => IntegrityTier::T3ToolOrDoc,
                _ => IntegrityTier::T4UntrustedExternal,
            };
            base.integrity_tier = base.integrity_tier.min(tier);
        }
    };
    if let Some(ref items) = ans.standing.items {
        observe(items);
    }
    observe(&ans.cued.items);
    observe(&ans.recent.items);
    // Primed terminology entries join integrity_tier and narrow conf_audience.
    for term in &ans.terminology.items {
        let tier = term
            .integrity_tier
            .unwrap_or(IntegrityTier::T4UntrustedExternal);
        base.integrity_tier = base.integrity_tier.min(tier);
        if let Some(synapse::engram::RecordAudience::Principals { ids }) = &term.audience {
            let universe: Vec<String> = base.conf_audience.union(ids).cloned().collect();
            if universe.len() <= 16 {
                let mut cur_mask = 0u16;
                let mut obs_mask = 0u16;
                for (bit, id) in universe.iter().enumerate() {
                    if base.conf_audience.contains(id) {
                        cur_mask |= 1u16 << bit;
                    }
                    if ids.contains(id) {
                        obs_mask |= 1u16 << bit;
                    }
                }
                let next_mask = synapse::security_kernel::narrow_audience_mask(cur_mask, obs_mask);
                base.conf_audience = universe
                    .into_iter()
                    .enumerate()
                    .filter(|(bit, _)| (next_mask & (1u16 << bit)) != 0)
                    .map(|(_, id)| id)
                    .collect();
            } else {
                base.conf_audience = base.conf_audience.intersection(ids).cloned().collect();
            }
        }
    }
    base
}

/// Checks whether text contains common Soma token prefixes or private key headers.
pub fn contains_secret_material(text: &str) -> bool {
    const MARKERS: &[&str] = &[
        "sdt_",
        "sbt_",
        "spt_",
        "sk-ant-",
        "sk-proj-",
        "ghp_",
        "gho_",
        "-----BEGIN ",
    ];
    MARKERS.iter().any(|m| text.contains(m))
}

fn format_viewer_id(local_host_id: Uuid, p: &AuthPrincipal) -> String {
    crate::authz::canonical_viewer_id(local_host_id, p)
}

fn auth_principal_to_wire(p: &AuthPrincipal) -> Principal {
    let subject = if p.kind == PrincipalKind::Bot {
        PrincipalSubject::Bot {
            id: BotId::from_uuid(p.id),
        }
    } else {
        PrincipalSubject::Person {
            id: PersonId::from_uuid(p.id),
        }
    };
    Principal {
        subject,
        display_name: None,
    }
}

fn local_perm_to_wire(p: LocalVaultPerm) -> WireVaultPerm {
    match p {
        LocalVaultPerm::Read => WireVaultPerm::Read,
        LocalVaultPerm::Prime => WireVaultPerm::Prime,
        LocalVaultPerm::Write => WireVaultPerm::Write,
        LocalVaultPerm::Admin => WireVaultPerm::Admin,
    }
}

fn local_classification_to_wire(c: Classification) -> DataClassification {
    match c {
        Classification::Public => DataClassification::Public,
        Classification::Internal => DataClassification::Internal,
        Classification::Confidential => DataClassification::Confidential,
        Classification::Restricted => DataClassification::Restricted,
    }
}

/// Generates a companion `<state_dir>/engram.toml` trusting the local `somad` host Ed25519 key
/// and provisioning `[vaults.mind-<bot_slug>]`, `[vaults.ws-<ws_slug>]`, and declared shared vaults.
pub fn generate_managed_engram_toml(
    mode: DeploymentMode,
    issuer_host_id: Uuid,
    issuer_name: &str,
    issuer_ed25519_pubkey_sha256: &str,
    socket_path: &Path,
) -> String {
    let mode_str = match mode {
        DeploymentMode::Personal => "personal",
        DeploymentMode::Standard => "standard",
        DeploymentMode::Organization => "organization",
    };
    let server_id = Uuid::new_v5(&issuer_host_id, b"managed-engram");
    format!(
        r#"schema_version = 1
mode = "{mode_str}"

[server]
id = "{server_id}"
name = "{issuer_name}-engram"
listen_unix = "{sock}"
listen_tcp = []

[trust.issuers.{issuer_name}]
host_id = "{issuer_host_id}"
ed25519_pubkey_sha256 = "{issuer_ed25519_pubkey_sha256}"
max_assertion_ttl_secs = 60
"#,
        sock = socket_path.display(),
    )
}

/// Expands [`generate_managed_engram_toml`] with vaults derived from `SomadConfig`.
pub fn generate_managed_engram_toml_for_config(
    cfg: &SomadConfig,
    issuer_ed25519_pubkey_sha256: &str,
    socket_path: &Path,
) -> String {
    generate_managed_engram_toml_for_config_with_state_dir(
        cfg,
        issuer_ed25519_pubkey_sha256,
        socket_path,
        None,
    )
}

/// Expands [`generate_managed_engram_toml`] with vaults derived from `SomadConfig` and
/// optional explicit sandbox storage isolation (`state_dir`, `data_dir`, `cache_dir`).
pub fn generate_managed_engram_toml_for_config_with_state_dir(
    cfg: &SomadConfig,
    issuer_ed25519_pubkey_sha256: &str,
    socket_path: &Path,
    explicit_state_dir: Option<&Path>,
) -> String {
    let mut out = generate_managed_engram_toml(
        cfg.mode,
        cfg.host.id,
        &cfg.host.name,
        issuer_ed25519_pubkey_sha256,
        socket_path,
    );
    if let Some(dir) = explicit_state_dir {
        let eng_state = dir.join("engram");
        let eng_cache = eng_state.join("cache");
        let marker = format!("listen_unix = \"{}\"\n", socket_path.display());
        let replacement = format!(
            "state_dir = \"{state}\"\ndata_dir = \"{state}\"\ncache_dir = \"{cache}\"\n{marker}",
            state = eng_state.display(),
            cache = eng_cache.display(),
        );
        out = out.replacen(&marker, &replacement, 1);
    }
    let resolver = VaultIdResolver::new(cfg.host.id, cfg.engram.vault_ids.clone(), None);
    let mut emitted_ids = BTreeSet::new();

    for (slug, bot) in &cfg.bots {
        let vref = format!("vault:mind-{}", bot.id);
        let vid = resolver.resolve(&vref);
        if emitted_ids.insert(vid) {
            let _ = write!(
                out,
                "\n[vaults.mind-{slug}]\nid = \"{vid}\"\nkind = \"agent_mind\"\nmax_classification = \"confidential\"\nallowed_issuers = [\"{host_id}\"]\n",
                host_id = cfg.host.id,
            );
        }
    }
    for (slug, ws) in &cfg.workspaces {
        let ws_id = ws
            .id
            .unwrap_or_else(|| Uuid::new_v5(&cfg.host.id, format!("ws:{slug}").as_bytes()));
        let vid = resolver.resolve(&format!("vault:ws-{slug}"));
        if emitted_ids.insert(vid) {
            let _ = write!(
                out,
                "\n[vaults.ws-{slug}]\nid = \"{vid}\"\nkind = \"workspace_docs\"\nworkspace_id = \"{ws_id}\"\nmax_classification = \"internal\"\nallowed_issuers = [\"{host_id}\"]\n",
                host_id = cfg.host.id,
            );
        }
    }
    let mut shared_refs = BTreeSet::new();
    for bot in cfg.bots.values() {
        for vref in bot.vaults.keys() {
            shared_refs.insert(vref.clone());
        }
    }
    for vref in shared_refs {
        let slug = vref.strip_prefix("vault:").unwrap_or(&vref);
        let vid = resolver.resolve(&vref);
        if emitted_ids.insert(vid) {
            let _ = write!(
                out,
                "\n[vaults.{slug}]\nid = \"{vid}\"\nkind = \"shared_mind\"\nmax_classification = \"internal\"\nallowed_issuers = [\"{host_id}\"]\n",
                host_id = cfg.host.id,
            );
        }
    }
    if cfg.mode == DeploymentMode::Personal {
        let owner_vid = resolver.resolve("vault:owner-mind");
        if emitted_ids.insert(owner_vid) {
            let _ = write!(
                out,
                "\n[vaults.owner-mind]\nid = \"{owner_vid}\"\nkind = \"shared_mind\"\nmax_classification = \"confidential\"\nallowed_issuers = [\"{host_id}\"]\n",
                host_id = cfg.host.id,
            );
        }
        if cfg.workspaces.is_empty() {
            let ws_id = Uuid::new_v5(&cfg.host.id, b"ws:default");
            let vid = resolver.resolve("vault:ws-default");
            if emitted_ids.insert(vid) {
                let _ = write!(
                    out,
                    "\n[vaults.ws-default]\nid = \"{vid}\"\nkind = \"workspace_docs\"\nworkspace_id = \"{ws_id}\"\nmax_classification = \"internal\"\nallowed_issuers = [\"{host_id}\"]\n",
                    host_id = cfg.host.id,
                );
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            let notes = PathBuf::from(home).join("Notes");
            if let Ok(meta) = std::fs::symlink_metadata(&notes)
                && meta.file_type().is_dir()
            {
                let notes_vid = resolver.resolve("vault:notes");
                if emitted_ids.insert(notes_vid) {
                    let _ = write!(
                        out,
                        "\n[vaults.notes]\nid = \"{notes_vid}\"\nkind = \"mounted_dir\"\npath = \"{path}\"\nread_only = true\nmax_classification = \"internal\"\nallowed_issuers = [\"{host_id}\"]\n",
                        path = notes.display(),
                        host_id = cfg.host.id,
                    );
                }
            }
        }
    }
    out
}

/// Resolves the `engram` executable path using precedence:
/// `cfg.engram.bin_path` → `ENGRAM_BIN` → sibling `engram` next to `current_exe()` → `"engram"` on `PATH`.
pub fn resolve_engram_bin_path(configured: Option<&Path>) -> PathBuf {
    if let Some(p) = configured {
        return p.to_path_buf();
    }
    if let Some(env_bin) = std::env::var_os("ENGRAM_BIN").filter(|s| !s.is_empty()) {
        return PathBuf::from(env_bin);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("engram");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("engram")
}

/// Supervised `engram` child process handle backed by `engram_client::ManagedEngram`.
pub struct ManagedEngramSupervisor {
    inner: ManagedEngram,
}

impl ManagedEngramSupervisor {
    pub async fn spawn(
        bin_path: &Path,
        config_path: &Path,
        socket_path: &Path,
    ) -> Result<Self, String> {
        let inner = ManagedEngram::spawn(
            bin_path,
            config_path,
            socket_path.to_path_buf(),
            Duration::from_secs(3),
        )
        .await?;
        Ok(Self { inner })
    }

    pub fn socket_path(&self) -> &Path {
        self.inner.socket_path()
    }

    pub async fn shutdown(self) -> Result<(), String> {
        self.inner.shutdown().await
    }
}

/// Builds a [`WireEngramConnector`] from `SomadConfig`, supporting Unix sockets and TCP/TLS mTLS.
pub fn build_wire_engram_connector(
    config: &SomadConfig,
    config_base_dir: &Path,
    state_dir: &Path,
    signing_key: HostSigningKey,
) -> Result<Option<Arc<WireEngramConnector>>, Box<dyn std::error::Error + Send + Sync>> {
    use crate::fs_util::resolve_path;

    let engram_toml_path = config.engram.config_path.as_deref().map_or_else(
        || state_dir.join("engram.toml"),
        |p| resolve_path(config_base_dir, p),
    );
    let mode = config.engram.effective_mode();
    if mode == crate::config::EngramMode::Disabled {
        return Ok(None);
    }

    let engram_toml_opt = engram_toml_path
        .exists()
        .then_some(engram_toml_path.as_path());
    let issuer_host_id = HostId::from_uuid(config.host.id);

    if let Some(ref sock) = config.engram.socket {
        let conn = WireEngramConnector::new(
            resolve_path(config_base_dir, sock),
            issuer_host_id,
            signing_key,
            &config.engram,
            engram_toml_opt,
        );
        return Ok(Some(Arc::new(conn)));
    }
    if mode == crate::config::EngramMode::Managed && config.engram.tcp_addr.is_none() {
        let conn = WireEngramConnector::new(
            state_dir.join("run/engramd.sock"),
            issuer_host_id,
            signing_key,
            &config.engram,
            engram_toml_opt,
        );
        return Ok(Some(Arc::new(conn)));
    }
    if let Some(ref tcp_addr) = config.engram.tcp_addr {
        let server_name = config
            .engram
            .server_name
            .clone()
            .unwrap_or_else(|| config.host.name.clone());
        let pinned_raw = config
            .engram
            .tls_cert_sha256
            .as_deref()
            .or(config.engram.tls_spki_sha256.as_deref());
        let pinned_fingerprint = pinned_raw
            .map(WireEngramConnector::parse_cert_fingerprint)
            .transpose()?;
        let ca_cert_path = config
            .engram
            .tls_ca_cert
            .as_deref()
            .map(|p| resolve_path(config_base_dir, p));
        let keys_dir = state_dir.join("keys");
        let default_cert = keys_dir.join("host.der");
        let default_key = keys_dir.join("host.pk8");
        let client_cert_path = config
            .engram
            .client_cert
            .as_deref()
            .map(|p| resolve_path(config_base_dir, p))
            .or_else(|| default_cert.exists().then_some(default_cert));
        let client_key_path = config
            .engram
            .client_key
            .as_deref()
            .map(|p| resolve_path(config_base_dir, p))
            .or_else(|| default_key.exists().then_some(default_key));
        let tls = TlsClientConfig {
            ca_cert_path,
            pinned_fingerprint,
            client_cert_path,
            client_key_path,
        };
        let conn = WireEngramConnector::new_tcp_tls(
            tcp_addr.clone(),
            server_name,
            tls,
            issuer_host_id,
            signing_key,
            &config.engram,
            engram_toml_opt,
        );
        return Ok(Some(Arc::new(conn)));
    }
    Ok(None)
}
