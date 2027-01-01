//! `somad.toml` configuration schema, validation, and deterministic `mode = "personal"` compilation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};
use synapse::ids::{AgentSlug, DaemonName, HostId, Timestamp};
use synapse::somad::{ExecutionMode, SquadMode};
use synapse::visibility::ContactVisibility;
use uuid::Uuid;

use crate::authz::Classification;
use crate::fs_util::{
    current_euid, parse_rfc3339_unix_secs, read_json_optional, write_json_atomic,
};

/// Required configuration schema version.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Maximum allowed Circle inclusion DAG depth (`docs/architecture/authorization.md` §1.3).
pub const MAX_CIRCLE_DAG_DEPTH: usize = 8;

/// Errors returned while loading, parsing, or validating `somad.toml`.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("I/O error reading config {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("TOML parse error: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("TOML serialize error: {0}")]
    Serialize(String),
    #[error("validation error: {0}")]
    Validation(String),
}

/// Deployment posture mode (`docs/architecture/authorization.md` §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    #[default]
    Personal,
    Standard,
    Organization,
}

/// Default role assigned to newly paired devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultDeviceRole {
    #[default]
    Observer,
    Operator,
}

/// Principal kind declared in `[principals.<slug>]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Human,
    Bot,
}

/// Bot capability tier lattice: `none < observe < chat < act < approve`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BotCapTier {
    #[default]
    None = 0,
    Observe = 1,
    Chat = 2,
    Act = 3,
    Approve = 4,
}

/// Vault permission flags (`docs/architecture/authorization.md` §1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultPerm {
    Read,
    Prime,
    Write,
    Admin,
}

/// Action verbs permitted inside peer grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerAction {
    Message,
    HandOff,
    Escalate,
    AcceptResult,
    CatalogRead,
    VaultList,
    VaultRead,
    VaultSearch,
    VaultWrite,
    VaultPrime,
    GroupChat,
}

/// Engram lifecycle mode managed by `somad`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngramMode {
    #[default]
    Managed,
    Remote,
    Disabled,
}

/// Root `somad.toml` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SomadConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub mode: DeploymentMode,
    pub host: HostConfig,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub engram: EngramConfig,
    #[serde(default)]
    pub worktrees: WorktreesConfig,
    #[serde(default)]
    pub harnesses: HarnessesConfig,
    /// Optional `[profiles.<slug>]` defaults (forward-compatible with `OOS-24`).
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileDefaultsConfig>,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub principals: BTreeMap<String, PrincipalConfig>,
    #[serde(default)]
    pub circles: BTreeMap<String, CircleConfig>,
    #[serde(default)]
    pub grants: GrantsConfig,
    #[serde(default)]
    pub trackers: BTreeMap<String, TrackerConfig>,
    #[serde(default)]
    pub bots: BTreeMap<String, BotConfig>,
    #[serde(default)]
    pub peers: BTreeMap<String, PeerConfig>,
    #[serde(default)]
    pub workspaces: BTreeMap<String, WorkspaceBootstrapConfig>,
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectBootstrapConfig>,
    #[serde(default)]
    pub squads: BTreeMap<String, SquadBootstrapConfig>,
    #[serde(default)]
    pub autopilots: BTreeMap<String, AutopilotBootstrapConfig>,
    /// Optional declarative `[rooms.<slug>]` group room templates (`ADR-0013`).
    #[serde(default)]
    pub rooms: BTreeMap<String, RoomBootstrapConfig>,
    /// Optional `[observability]` retention and opt-in OTLP export configuration (`ADR-0014`).
    #[serde(default)]
    pub observability: ObservabilityConfig,
}

/// Top-level `[observability]` configuration table (`ADR-0014`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    #[serde(default = "default_trace_retention_secs")]
    pub retention_secs: u64,
    #[serde(default = "default_trace_max_bytes")]
    pub max_bytes: u64,
    #[serde(default)]
    pub otlp: OtlpExportConfig,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            retention_secs: default_trace_retention_secs(),
            max_bytes: default_trace_max_bytes(),
            otlp: OtlpExportConfig::default(),
        }
    }
}

fn default_trace_retention_secs() -> u64 {
    crate::observability::DEFAULT_RETENTION_SECS
}

fn default_trace_max_bytes() -> u64 {
    crate::observability::DEFAULT_MAX_TRACE_BYTES
}

/// Wire protocol for opt-in OTLP export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpProtocolConfig {
    #[default]
    HttpProtobuf,
    HttpJson,
    Grpc,
}

/// Secret reference for an OTLP request header — inline plaintext strings are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OtlpHeaderSecretRef {
    Env { env: String },
    Keychain { keychain: String },
}

/// `[observability.otlp]` opt-in exporter settings (off by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpExportConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: OtlpProtocolConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default = "default_otlp_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, OtlpHeaderSecretRef>,
}

impl Default for OtlpExportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: OtlpProtocolConfig::default(),
            endpoint: None,
            timeout_ms: default_otlp_timeout_ms(),
            tls_ca_cert: None,
            headers: BTreeMap::new(),
        }
    }
}

fn default_otlp_timeout_ms() -> u64 {
    5_000
}

/// Payload export mode for per-Profile OTLP export (`ADR-0014` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpPayloadModeConfig {
    #[default]
    MetadataOnly,
    RedactedPayloads,
}

/// Per-Profile `[profiles.<slug>.observability]` opt-in toggle.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileObservabilityConfig {
    #[serde(default)]
    pub otlp_enabled: bool,
    #[serde(default)]
    pub payload_mode: OtlpPayloadModeConfig,
}

/// `[host]` configuration table.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub id: Uuid,
    pub name: String,
    pub key_file: PathBuf,
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    pub listen_unix: PathBuf,
    #[serde(default)]
    pub listen_tcp: Vec<String>,
    #[serde(default)]
    pub listen_peer: Vec<String>,
    #[serde(default)]
    pub default_device_role: DefaultDeviceRole,
    #[serde(default)]
    pub tailscale: TailscaleConfig,
}

/// `[host.tailscale]` configuration table.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailscaleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub serve_tcp: bool,
}

/// `[defaults]` configuration table.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    #[serde(default = "default_max_hops")]
    pub max_hops: u8,
    #[serde(default = "default_worker_max_depth")]
    pub worker_max_depth: u8,
    #[serde(default = "default_workers_per_task")]
    pub workers_per_task: u16,
    #[serde(default)]
    pub require_grant_expiry_for_peers: Option<bool>,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            max_hops: default_max_hops(),
            worker_max_depth: default_worker_max_depth(),
            workers_per_task: default_workers_per_task(),
            require_grant_expiry_for_peers: None,
        }
    }
}

fn default_max_hops() -> u8 {
    4
}

fn default_worker_max_depth() -> u8 {
    3
}

fn default_workers_per_task() -> u16 {
    32
}

/// `[engram]` connection and supervision configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngramConfig {
    #[serde(default)]
    pub mode: Option<EngramMode>,
    #[serde(default)]
    pub bin_path: Option<PathBuf>,
    #[serde(default)]
    pub config_path: Option<PathBuf>,
    #[serde(default)]
    pub socket: Option<PathBuf>,
    #[serde(default)]
    pub tcp_addr: Option<String>,
    #[serde(default)]
    pub tls_spki_sha256: Option<String>,
    #[serde(default)]
    pub tls_cert_sha256: Option<String>,
    #[serde(default)]
    pub tls_ca_cert: Option<PathBuf>,
    #[serde(default)]
    pub client_cert: Option<PathBuf>,
    #[serde(default)]
    pub client_key: Option<PathBuf>,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub prime_timeout_ms: Option<u64>,
    #[serde(default)]
    pub prime_budget: Option<PrimeBudgetConfig>,
    #[serde(default)]
    pub vault_ids: BTreeMap<String, Uuid>,
}

/// Optional `[engram.prime_budget]` overrides for standing/cued/recent/terminology token budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrimeBudgetConfig {
    #[serde(default = "default_prime_standing")]
    pub standing: u32,
    #[serde(default = "default_prime_cued")]
    pub cued: u32,
    #[serde(default = "default_prime_recent")]
    pub recent: u32,
    #[serde(default = "default_prime_terminology")]
    pub terminology: u32,
}

fn default_prime_standing() -> u32 {
    synapse::engram::priming::DEFAULT_STANDING_BUDGET
}

fn default_prime_cued() -> u32 {
    synapse::engram::priming::DEFAULT_CUED_BUDGET
}

fn default_prime_recent() -> u32 {
    synapse::engram::priming::DEFAULT_RECENT_BUDGET
}

fn default_prime_terminology() -> u32 {
    synapse::engram::priming::DEFAULT_TERMINOLOGY_BUDGET
}

impl Default for PrimeBudgetConfig {
    fn default() -> Self {
        Self {
            standing: default_prime_standing(),
            cued: default_prime_cued(),
            recent: default_prime_recent(),
            terminology: default_prime_terminology(),
        }
    }
}

impl PrimeBudgetConfig {
    /// Converts to the wire `PrimeBudget` struct.
    pub fn to_wire(self) -> synapse::engram::priming::PrimeBudget {
        synapse::engram::priming::PrimeBudget {
            standing: self.standing,
            cued: self.cued,
            recent: self.recent,
            terminology: self.terminology,
        }
    }
}

/// Cleanup policy for Git worktrees after a run finishes or cancels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeCleanupPolicy {
    #[default]
    OnEmptyOrCancel,
    Always,
    Keep,
}

/// `[worktrees]` configuration for parallel Git worktree isolation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreesConfig {
    #[serde(default)]
    pub root_dir: Option<PathBuf>,
    #[serde(default)]
    pub base_ref: Option<String>,
    #[serde(default)]
    pub cleanup: WorktreeCleanupPolicy,
}

/// Harness implementation identifier selectable purely via `somad.toml`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKindConfig {
    #[default]
    Deterministic,
    Antigravity,
    Codex,
    ClaudeCode,
    Opencode,
    MistralVibe,
}

/// Transport mode used by an external harness adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessTransportConfig {
    #[default]
    Auto,
    Acp,
    StreamJson,
}

/// Permission handling posture for a harness profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessPermissionMode {
    #[default]
    Mediate,
    ReadOnly,
    AcceptEdits,
    Auto,
}

/// Provider command, prepended args, optional model, and environment variable override table.
///
/// Custom `Debug` masks all `env` values as `"[REDACTED]"`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderOverrideConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl std::fmt::Debug for ProviderOverrideConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_env: BTreeMap<&str, &str> = self
            .env
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("ProviderOverrideConfig")
            .field("command", &self.command)
            .field("args", &self.args)
            .field("model", &self.model)
            .field("env", &redacted_env)
            .finish()
    }
}

/// Role of a bot in config (`worker` vs. `lead`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotRoleConfig {
    #[default]
    Worker,
    Lead,
}

/// Intake policy for Team Leads and projects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntakePolicyConfig {
    #[default]
    TriageOnly,
    AutoDispatch,
}

/// Worker concurrency limits (forbidden on Team Leads).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConcurrencyConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_waiting: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_progress: Option<u32>,
}

/// Non-security bot persona metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotPersonaConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_cue: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bio: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soul_path: Option<PathBuf>,
}

/// Scoped harness/model/provider override used for Lead `InternalRoutingThread` layers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedHarnessOverrideConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderOverrideConfig>,
}

/// Per-Profile, per-Lead overrides keyed by project slug.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileBotRoutingConfig {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub internal_routing_projects: BTreeMap<String, ScopedHarnessOverrideConfig>,
}

/// Favorite bot tile entry under `[[profiles.<slug>.favorites]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FavoriteBotConfig {
    pub target_host_id: Uuid,
    pub bot_id: Uuid,
    #[serde(default)]
    pub sort_order: i32,
}

/// Placement kind in XDG TOML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpacePlacementKindConfig {
    TeamFolder,
    Standalone,
}

/// Space placement entry under `[[profiles.<slug>.spaces.placements]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpacePlacementConfig {
    pub target_host_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub squad_id: Option<Uuid>,
    pub placement: SpacePlacementKindConfig,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collapsed_default: Option<bool>,
}

/// Space definition under `[[profiles.<slug>.spaces]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceConfig {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub cue: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_token: Option<String>,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub placements: Vec<SpacePlacementConfig>,
}

/// `[profiles.<slug>]` configuration (OOS-28 defaults + ADR-0012 isolation & layout).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDefaultsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cue: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_hosts: Option<Vec<Uuid>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_vaults: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vault_ceiling: BTreeMap<String, Vec<VaultPerm>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layout_writers: Vec<String>,
    #[serde(default)]
    pub layout_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderOverrideConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub providers: BTreeMap<HarnessKindConfig, ProviderOverrideConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub favorites: Vec<FavoriteBotConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spaces: Vec<SpaceConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bots: BTreeMap<String, ProfileBotRoutingConfig>,
    #[serde(default)]
    pub observability: ProfileObservabilityConfig,
}

/// `[harnesses]` top-level section.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessesConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderOverrideConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub providers: BTreeMap<HarnessKindConfig, ProviderOverrideConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, HarnessProfileConfig>,
}

/// Reusable named profile (`[harnesses.profiles.<name>]`) or inline `bots.<slug>.harness` table.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessProfileConfig {
    pub kind: HarnessKindConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_bin: Option<PathBuf>,
    #[serde(default)]
    pub transport: HarnessTransportConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(default)]
    pub permission_mode: HarnessPermissionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl std::fmt::Debug for HarnessProfileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_env: BTreeMap<&str, &str> = self
            .env
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("HarnessProfileConfig")
            .field("kind", &self.kind)
            .field("command", &self.command)
            .field("args", &self.args)
            .field("bin", &self.bin)
            .field("acp_bin", &self.acp_bin)
            .field("transport", &self.transport)
            .field("model", &self.model)
            .field("effort", &self.effort)
            .field("permission_mode", &self.permission_mode)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_turns", &self.max_turns)
            .field("max_budget_usd", &self.max_budget_usd)
            .field("extra_args", &self.extra_args)
            .field("env", &redacted_env)
            .finish()
    }
}

impl HarnessProfileConfig {
    /// Returns the transport-aware effective command override (if any) matching
    /// the concrete adapter's binary selection.
    pub fn effective_command(&self) -> Option<String> {
        if let Some(ref cmd) = self.command {
            return Some(cmd.clone());
        }
        match self.kind {
            HarnessKindConfig::Deterministic => None,
            HarnessKindConfig::Codex | HarnessKindConfig::ClaudeCode => {
                self.bin.as_ref().map(|p| p.display().to_string())
            }
            HarnessKindConfig::Antigravity
            | HarnessKindConfig::Opencode
            | HarnessKindConfig::MistralVibe => match self.transport {
                HarnessTransportConfig::StreamJson => {
                    self.bin.as_ref().map(|p| p.display().to_string())
                }
                HarnessTransportConfig::Auto | HarnessTransportConfig::Acp => self
                    .acp_bin
                    .as_ref()
                    .or(self.bin.as_ref())
                    .map(|p| p.display().to_string()),
            },
        }
    }

    /// Returns the effective executable for headless/stream-JSON runs.
    /// `command` overrides `bin`.
    pub fn effective_bin(&self, default_bin: &str) -> PathBuf {
        if let Some(ref cmd) = self.command {
            return PathBuf::from(cmd);
        }
        self.bin
            .clone()
            .unwrap_or_else(|| PathBuf::from(default_bin))
    }

    /// Returns the effective executable for ACP stdio runs.
    /// `command` overrides both `acp_bin` and `bin`.
    pub fn effective_acp_bin(&self, default_bin: &str) -> PathBuf {
        if let Some(ref cmd) = self.command {
            return PathBuf::from(cmd);
        }
        self.acp_bin
            .clone()
            .or_else(|| self.bin.clone())
            .unwrap_or_else(|| PathBuf::from(default_bin))
    }
}

/// `bots.<slug>.harness` selector accepting either a kind/profile name string or an inline profile table.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BotHarnessSelection {
    Name(String),
    Inline(Box<HarnessProfileConfig>),
}

impl EngramConfig {
    /// Returns the effective Engram lifecycle mode.
    pub fn effective_mode(&self) -> EngramMode {
        if let Some(mode) = self.mode {
            return mode;
        }
        if self.tcp_addr.is_some() && self.socket.is_none() {
            EngramMode::Remote
        } else {
            EngramMode::Managed
        }
    }
}

/// `[audit]` ledger configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub hash_chained: bool,
    #[serde(default = "default_true")]
    pub log_admissions: bool,
    #[serde(default = "default_true")]
    pub log_denials: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            hash_chained: true,
            log_admissions: true,
            log_denials: true,
        }
    }
}

fn default_true() -> bool {
    true
}

/// `[principals.<slug>]` entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalConfig {
    pub id: Uuid,
    pub kind: PrincipalKind,
    #[serde(default)]
    pub oidc_issuer: Option<String>,
    #[serde(default)]
    pub oidc_sub: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_classification: Option<Classification>,
    /// Immutable upstream tracker user ID bindings (`tracker_alias -> external_user_id`).
    #[serde(default)]
    pub external: BTreeMap<String, String>,
    /// Optional per-principal secret refs (`tracker_alias -> SecretRef`).
    #[serde(default)]
    pub tracker_secrets: BTreeMap<String, crate::tracker_secrets::SecretRef>,
}

/// `[circles.<slug>]` entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CircleConfig {
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub includes: Vec<String>,
}

/// `[grants]` section.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantsConfig {
    #[serde(default)]
    pub bot: Vec<BotGrantConfig>,
    #[serde(default)]
    pub vault: Vec<VaultGrantConfig>,
    #[serde(default)]
    pub tracker: Vec<TrackerGrantConfig>,
}

/// External tracker permission set (`ADR-0010`, `INV-TRACKER-OBO`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackerPerm {
    Read,
    Comment,
    Write,
    Admin,
}

/// `[[grants.tracker]]` rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackerGrantConfig {
    pub subjects: Vec<String>,
    pub trackers: Vec<String>,
    pub perms: Vec<TrackerPerm>,
}

/// `[trackers.<alias>]` configuration table (`deny_unknown_fields` rejects inline tokens).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackerConfig {
    pub kind: synapse::tracker::TrackerProviderKind,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub project_path: Option<String>,
    #[serde(default)]
    pub project_identifier: Option<String>,
    #[serde(default)]
    pub status_prefix: Option<String>,
    #[serde(default)]
    pub scoped_labels: bool,
    #[serde(default)]
    pub optimistic_lock: bool,
    #[serde(default)]
    pub status_id_map: BTreeMap<String, u64>,
    #[serde(default)]
    pub closed_status_ids: Vec<u64>,
    #[serde(default)]
    pub auth: Option<crate::tracker_secrets::SecretRef>,
    #[serde(default)]
    pub webhook_secret: Option<crate::tracker_secrets::SecretRef>,
    #[serde(default)]
    pub credential_ceiling: Vec<TrackerPerm>,
    #[serde(default)]
    pub private_notes_circles: Vec<String>,
    #[serde(default)]
    pub plugin_command: Option<String>,
    #[serde(default)]
    pub plugin_args: Vec<String>,
}

/// `[projects.<slug>.tracker]` binding table.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectTrackerBindingConfig {
    pub tracker: String,
    #[serde(default)]
    pub write_mode: synapse::tracker::WriteMode,
    #[serde(default)]
    pub post_run_summary_comment: bool,
    #[serde(default)]
    pub auto_start_on_external_transition: bool,
}

/// `[[grants.bot]]` rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotGrantConfig {
    pub subjects: Vec<String>,
    pub targets: Vec<String>,
    pub tier: BotCapTier,
}

/// `[[grants.vault]]` rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultGrantConfig {
    pub subjects: Vec<String>,
    pub vaults: Vec<String>,
    pub perms: Vec<VaultPerm>,
}

/// `[bots.<slug>]` entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfig {
    pub id: Uuid,
    #[serde(default = "default_contact_private")]
    pub contact: ContactVisibility,
    #[serde(default)]
    pub internal_senders: Vec<Uuid>,
    #[serde(default = "default_bot_tier")]
    pub tier_ceiling: BotCapTier,
    #[serde(default)]
    pub vaults: BTreeMap<String, Vec<VaultPerm>>,
    #[serde(default)]
    pub trackers: BTreeMap<String, Vec<TrackerPerm>>,
    #[serde(default)]
    pub policy: BotPolicyConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default)]
    pub bot_role: BotRoleConfig,
    #[serde(default = "default_direct_chat_allowed")]
    pub direct_chat_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intake_policy: Option<IntakePolicyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<BotConcurrencyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<BotPersonaConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<BotHarnessSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderOverrideConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_routing_provider: Option<ScopedHarnessOverrideConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_classification: Option<Classification>,
}

fn default_direct_chat_allowed() -> bool {
    true
}

fn default_contact_private() -> ContactVisibility {
    ContactVisibility::Private
}

fn default_bot_tier() -> BotCapTier {
    BotCapTier::Act
}

/// `[bots.<slug>.policy]` directional edges & approval gates.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotPolicyConfig {
    #[serde(default)]
    pub upward: Vec<String>,
    #[serde(default)]
    pub lateral: Vec<String>,
    #[serde(default)]
    pub downward: Vec<String>,
    #[serde(default)]
    pub cross_server: Vec<String>,
    #[serde(default)]
    pub approvers: Vec<String>,
    #[serde(default)]
    pub ask_before: Vec<String>,
    #[serde(default)]
    pub max_hops: Option<u8>,
}

/// `[peers.<alias>]` federated peer entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub host_id: Uuid,
    pub daemon_name: String,
    pub endpoint: String,
    pub tls_spki_sha256: String,
    pub ed25519_pubkey_sha256: String,
    pub enrollment_id: Uuid,
    pub grant_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spt_secret: Option<String>,
    #[serde(default)]
    pub inbound_grants: Vec<InboundPeerGrantConfig>,
    #[serde(default)]
    pub outbound_grants: Vec<OutboundPeerGrantConfig>,
}

/// Allowed caller pin inside an inbound peer grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteCallerRef {
    pub kind: PrincipalKind,
    pub id: Uuid,
    pub address: String,
}

/// Remote target bot pin inside an outbound peer grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteTargetRef {
    pub id: Uuid,
    pub address: String,
}

/// `[[peers.<alias>.inbound_grants]]` rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundPeerGrantConfig {
    pub id: Uuid,
    pub allowed_callers: Vec<RemoteCallerRef>,
    pub target_bots: Vec<String>,
    pub allowed_actions: Vec<PeerAction>,
    #[serde(default = "default_bot_tier")]
    pub max_tier: BotCapTier,
    pub max_hops: u8,
    #[serde(default)]
    pub vault_ceiling: BTreeMap<String, Vec<VaultPerm>>,
    #[serde(default)]
    pub tracker_ceiling: BTreeMap<String, Vec<TrackerPerm>>,
    #[serde(default, deserialize_with = "deserialize_optional_toml_timestamp")]
    pub expires_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_classification: Option<Classification>,
}

/// `[[peers.<alias>.outbound_grants]]` rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundPeerGrantConfig {
    pub id: Uuid,
    pub allowed_initiators: Vec<String>,
    pub sending_bots: Vec<String>,
    pub remote_targets: Vec<RemoteTargetRef>,
    pub allowed_actions: Vec<PeerAction>,
    pub max_hops: u8,
    #[serde(default, deserialize_with = "deserialize_optional_toml_timestamp")]
    pub expires_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_classification: Option<Classification>,
}

/// Deserializes either a native TOML datetime or an RFC 3339 string into `Option<Timestamp>`.
fn deserialize_optional_toml_timestamp<'de, D>(
    deserializer: D,
) -> Result<Option<Timestamp>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawTs {
        Dt(toml::value::Datetime),
        Str(String),
    }

    let opt = Option::<RawTs>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let text = match raw {
        RawTs::Dt(dt) => dt.to_string(),
        RawTs::Str(s) => s,
    };
    Timestamp::parse(&text)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

/// Optional declarative `[workspaces.<slug>]` bootstrap entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceBootstrapConfig {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub display_name: String,
    #[serde(default)]
    pub viewers: Vec<String>,
    #[serde(default)]
    pub tracker: Option<ProjectTrackerBindingConfig>,
}

/// Optional declarative `[projects.<slug>]` bootstrap entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectBootstrapConfig {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub workspace: String,
    pub key_prefix: String,
    pub name: String,
    #[serde(default = "default_execution_mode")]
    pub execution_mode: ExecutionMode,
    #[serde(default)]
    pub resources: Vec<ProjectResourceBootstrap>,
    #[serde(default)]
    pub saved_views: Vec<SavedViewBootstrap>,
    #[serde(default)]
    pub workflow: Vec<WorkflowColumnBootstrap>,
    #[serde(default)]
    pub lead_bot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intake_policy: Option<IntakePolicyConfig>,
    #[serde(default)]
    pub viewers: Vec<String>,
    #[serde(default)]
    pub tracker: Option<ProjectTrackerBindingConfig>,
}

fn default_execution_mode() -> ExecutionMode {
    ExecutionMode::InPlace
}

/// Declarative project resource pointer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectResourceBootstrap {
    pub kind: String,
    pub label: String,
    pub locator: String,
}

/// Declarative saved view.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedViewBootstrap {
    pub view_id: String,
    pub name: String,
    pub filter_expr: String,
}

/// Declarative workflow column.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowColumnBootstrap {
    pub key: String,
    pub label: String,
    pub category: String,
    pub position: u32,
    #[serde(default)]
    pub handoff_bot: Option<String>,
    #[serde(default)]
    pub starts_run_on_enter: bool,
    #[serde(default)]
    pub allowed_next: Vec<String>,
}

/// Optional declarative `[squads.<slug>]` bootstrap entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SquadBootstrapConfig {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub workspace: String,
    pub name: String,
    #[serde(default = "default_squad_mode")]
    pub mode: SquadMode,
    #[serde(default)]
    pub leader: Option<String>,
    #[serde(default)]
    pub members: Vec<String>,
}

fn default_squad_mode() -> SquadMode {
    SquadMode::Leader
}

/// Optional declarative `[autopilots.<slug>]` bootstrap entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutopilotBootstrapConfig {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub workspace: String,
    pub name: String,
    pub trigger: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub target_bot: String,
}

/// Optional declarative `[rooms.<slug>]` bootstrap template (`ADR-0013`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomBootstrapConfig {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub title: String,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub bots: Vec<String>,
    #[serde(default)]
    pub trigger_mode: Option<String>,
    #[serde(default)]
    pub lead_bot: Option<String>,
    #[serde(default)]
    pub require_distinct_approver: bool,
}

/// Persisted owner record for `mode = "personal"` (`<state_dir>/owner.json`, `0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRecord {
    pub owner_id: Uuid,
    pub euid: u32,
}

/// Loads or creates `<state_dir>/owner.json` (`0600`), bound to the current daemon `euid`.
pub fn load_or_create_owner(state_dir: &Path) -> Result<OwnerRecord, ConfigError> {
    let path = state_dir.join("owner.json");
    let euid = current_euid();
    if let Some(existing) =
        read_json_optional::<OwnerRecord>(&path).map_err(|source| ConfigError::Io {
            path: path.clone(),
            source,
        })?
    {
        if existing.euid != euid {
            return Err(ConfigError::Validation(format!(
                "owner.json euid mismatch: file bound to {}, daemon running as {}",
                existing.euid, euid
            )));
        }
        return Ok(existing);
    }
    let owner = OwnerRecord {
        owner_id: Uuid::now_v7(),
        euid,
    };
    write_json_atomic(&path, &owner).map_err(|source| ConfigError::Io { path, source })?;
    Ok(owner)
}

/// Reads and parses `somad.toml` from disk.
pub fn load_config(path: &Path) -> Result<SomadConfig, ConfigError> {
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_config(&raw)
}

/// Parses a `somad.toml` string with strict `deny_unknown_fields`.
pub fn parse_config(raw: &str) -> Result<SomadConfig, ConfigError> {
    let cfg: SomadConfig = toml::from_str(raw)?;
    Ok(cfg)
}

/// Generates a minimal default `mode = "personal"` `somad.toml` for `soma up`
/// with explicit `state_dir` and `runtime_dir`.
pub fn default_personal_config_toml_with_runtime(
    state_dir: &Path,
    runtime_dir: &Path,
    daemon_name: &str,
) -> String {
    let host_id = Uuid::now_v7();
    let bot_id = Uuid::now_v7();
    let key_file = state_dir.join("keys/host.ed25519");
    let unix_sock = runtime_dir.join("somad.sock");
    let engram_sock = runtime_dir.join("engramd.sock");
    format!(
        r#"schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "{daemon_name}"
key_file = "{key_file}"
listen_unix = "{unix_sock}"
listen_tcp = []

[defaults]
max_hops = 4
worker_max_depth = 3
workers_per_task = 32

[engram]
mode = "managed"
socket = "{engram_sock}"

[bots.chief]
id = "{bot_id}"
contact = "private"
tier_ceiling = "act"
"#,
        key_file = key_file.display(),
        unix_sock = unix_sock.display(),
        engram_sock = engram_sock.display(),
    )
}

/// Generates a minimal default `mode = "personal"` `somad.toml` for `soma up`.
///
/// Uses `<state_dir>/run/` for runtime sockets so explicit `--state-dir`
/// invocations remain completely self-contained.
pub fn default_personal_config_toml(state_dir: &Path, daemon_name: &str) -> String {
    default_personal_config_toml_with_runtime(state_dir, &state_dir.join("run"), daemon_name)
}

/// Validates and expands a `SomadConfig` into a normalized canonical form ready for policy compilation.
///
/// In `mode = "personal"`, synthesizes `principals.owner`, `circles.owner`, and
/// `circle:owner` bot/vault grants (excluding `contact = "internal"` bots) into
/// the exact same AST used by `standard` and `organization` — zero runtime mode checks.
#[allow(clippy::too_many_lines)]
pub fn validate_and_expand(
    raw: &SomadConfig,
    owner: Option<&OwnerRecord>,
) -> Result<SomadConfig, ConfigError> {
    if raw.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(ConfigError::Validation(format!(
            "unsupported schema_version {}; expected {SUPPORTED_SCHEMA_VERSION}",
            raw.schema_version
        )));
    }
    DaemonName::parse(&raw.host.name).map_err(|e| {
        ConfigError::Validation(format!("invalid host.name '{}': {e}", raw.host.name))
    })?;

    if raw.defaults.max_hops == 0 {
        return Err(ConfigError::Validation(
            "defaults.max_hops must be >= 1".to_owned(),
        ));
    }

    if let Some(ms) = raw.engram.prime_timeout_ms
        && ms == 0
    {
        return Err(ConfigError::Validation(
            "engram.prime_timeout_ms must be >= 1".to_owned(),
        ));
    }
    if let Some(budget) = raw.engram.prime_budget
        && !budget.to_wire().is_valid()
    {
        return Err(ConfigError::Validation(format!(
            "engram.prime_budget layer exceeds maximum {}",
            synapse::engram::priming::MAX_LAYER_BUDGET
        )));
    }
    if let Some(ref default_harness) = raw.harnesses.default {
        validate_harness_name(
            default_harness,
            &raw.harnesses.profiles,
            "harnesses.default",
        )?;
    }
    if let Some(ref ov) = raw.harnesses.provider {
        validate_provider_override(ov, "harnesses.provider")?;
    }
    for (kind, ov) in &raw.harnesses.providers {
        validate_provider_override(ov, &format!("harnesses.providers.{kind:?}"))?;
    }
    for (name, profile) in &raw.harnesses.profiles {
        validate_harness_profile(profile, &format!("harnesses.profiles.{name}"))?;
    }
    for (slug, prof) in &raw.profiles {
        AgentSlug::parse(slug)
            .map_err(|e| ConfigError::Validation(format!("invalid profile slug '{slug}': {e}")))?;
        if let Some(ref h) = prof.harness {
            validate_harness_name(
                h,
                &raw.harnesses.profiles,
                &format!("profiles.{slug}.harness"),
            )?;
        }
        if let Some(ref ov) = prof.provider {
            validate_provider_override(ov, &format!("profiles.{slug}.provider"))?;
        }
        for (kind, ov) in &prof.providers {
            validate_provider_override(ov, &format!("profiles.{slug}.providers.{kind:?}"))?;
        }
    }
    for (slug, bot) in &raw.bots {
        if let Some(ref prof_slug) = bot.profile
            && !raw.profiles.contains_key(prof_slug)
        {
            return Err(ConfigError::Validation(format!(
                "bots.{slug}.profile references unknown profile '{prof_slug}'"
            )));
        }
        if let Some(ref sel) = bot.harness {
            match sel {
                BotHarnessSelection::Name(name) => {
                    validate_harness_name(
                        name,
                        &raw.harnesses.profiles,
                        &format!("bots.{slug}.harness"),
                    )?;
                }
                BotHarnessSelection::Inline(profile) => {
                    validate_harness_profile(profile, &format!("bots.{slug}.harness"))?;
                }
            }
        }
        if let Some(ref ov) = bot.provider {
            validate_provider_override(ov, &format!("bots.{slug}.provider"))?;
        }
        let eff = resolve_bot_harness_profile(raw, slug);
        if eff.kind == HarnessKindConfig::Deterministic
            && (eff.command.is_some() || eff.bin.is_some() || eff.acp_bin.is_some())
        {
            return Err(ConfigError::Validation(format!(
                "bots.{slug}: cannot set provider command/bin/acp_bin override on 'deterministic' harness"
            )));
        }
    }

    let mut cfg = raw.clone();
    let require_expiry = cfg
        .defaults
        .require_grant_expiry_for_peers
        .unwrap_or(cfg.mode == DeploymentMode::Organization);
    cfg.defaults.require_grant_expiry_for_peers = Some(require_expiry);

    // Deterministic `mode = "personal"` compile-time expansion (§2.3).
    if cfg.mode == DeploymentMode::Personal {
        let owner_id = owner.map_or_else(
            || Uuid::new_v5(&cfg.host.id, b"personal-owner"),
            |o| o.owner_id,
        );
        cfg.principals
            .entry("owner".to_owned())
            .or_insert_with(|| PrincipalConfig {
                id: owner_id,
                kind: PrincipalKind::Human,
                oidc_issuer: None,
                oidc_sub: None,
                display_name: Some("Owner".to_owned()),
                max_classification: None,
                external: BTreeMap::new(),
                tracker_secrets: BTreeMap::new(),
            });
        let owner_circle = cfg.circles.entry("owner".to_owned()).or_default();
        if !owner_circle.members.iter().any(|m| m == "human:owner") {
            owner_circle.members.push("human:owner".to_owned());
        }

        // Grant circle:owner -> all non-internal local bots at `approve`.
        let non_internal_targets: Vec<String> = cfg
            .bots
            .iter()
            .filter(|(_, b)| b.contact != ContactVisibility::Internal)
            .map(|(slug, _)| format!("bot:{slug}"))
            .collect();
        if !non_internal_targets.is_empty() {
            cfg.grants.bot.push(BotGrantConfig {
                subjects: vec!["circle:owner".to_owned()],
                targets: non_internal_targets,
                tier: BotCapTier::Approve,
            });
        }

        // Collect all declared vaults referenced by bots, workspaces, personal first-run vaults,
        // and engram.vault_ids for owner grants.
        let mut all_vaults = BTreeSet::new();
        for bot in cfg.bots.values() {
            for vault_ref in bot.vaults.keys() {
                all_vaults.insert(vault_ref.clone());
            }
            all_vaults.insert(format!("vault:mind-{}", bot.id));
        }
        all_vaults.insert("vault:owner-mind".to_owned());
        all_vaults.insert("vault:ws-default".to_owned());
        all_vaults.insert("vault:notes".to_owned());
        for slug in cfg.workspaces.keys() {
            all_vaults.insert(format!("vault:ws-{slug}"));
        }
        for vault_ref in cfg.engram.vault_ids.keys() {
            if vault_ref.starts_with("vault:") {
                all_vaults.insert(vault_ref.clone());
            } else {
                all_vaults.insert(format!("vault:{vault_ref}"));
            }
        }
        if !all_vaults.is_empty() {
            cfg.grants.vault.push(VaultGrantConfig {
                subjects: vec!["circle:owner".to_owned()],
                vaults: all_vaults.into_iter().collect(),
                perms: vec![
                    VaultPerm::Read,
                    VaultPerm::Prime,
                    VaultPerm::Write,
                    VaultPerm::Admin,
                ],
            });
        }
    }

    // Validate bots: slug format, reserved names, tier ceiling <= act, unique IDs.
    let mut seen_ids = BTreeSet::new();
    let mut bot_ids_by_slug = BTreeMap::new();
    for (slug, p) in &cfg.principals {
        if p.kind == PrincipalKind::Bot {
            AgentSlug::parse(slug).map_err(|e| {
                ConfigError::Validation(format!("invalid bot principal slug '{slug}': {e}"))
            })?;
        }
        if !seen_ids.insert(p.id) {
            return Err(ConfigError::Validation(format!(
                "duplicate principal UUID {}",
                p.id
            )));
        }
    }
    for (slug, bot) in &cfg.bots {
        AgentSlug::parse(slug)
            .map_err(|e| ConfigError::Validation(format!("invalid bot slug '{slug}': {e}")))?;
        if bot.tier_ceiling > BotCapTier::Act {
            return Err(ConfigError::Validation(format!(
                "bot '{slug}' tier_ceiling cannot exceed 'act' (got {:?})",
                bot.tier_ceiling
            )));
        }
        if !seen_ids.insert(bot.id) {
            return Err(ConfigError::Validation(format!(
                "duplicate UUID {} for bot '{slug}'",
                bot.id
            )));
        }
        if bot.bot_role == BotRoleConfig::Lead
            && bot
                .concurrency
                .is_some_and(|c| c.max_waiting.is_some() || c.max_in_progress.is_some())
        {
            return Err(ConfigError::Validation(format!(
                "lead bot '{slug}' cannot configure personal worker concurrency limits"
            )));
        }
        if let Some(ref irp) = bot.internal_routing_provider {
            if let Some(ref h) = irp.harness {
                validate_harness_name(
                    h,
                    &cfg.harnesses.profiles,
                    &format!("bots.{slug}.internal_routing_provider.harness"),
                )?;
            }
            if let Some(ref pov) = irp.provider {
                validate_provider_override(
                    pov,
                    &format!("bots.{slug}.internal_routing_provider.provider"),
                )?;
            }
        }
        bot_ids_by_slug.insert(slug.clone(), bot.id);
    }

    // Validate peer pinning & grant expiry rules.
    let mut pinned_remote_principals: BTreeSet<(Uuid, PrincipalKind, Uuid)> = BTreeSet::new();
    for (alias, peer) in &cfg.peers {
        DaemonName::parse(&peer.daemon_name).map_err(|e| {
            ConfigError::Validation(format!("peer '{alias}' invalid daemon_name: {e}"))
        })?;
        validate_sha256_hex("tls_spki_sha256", &peer.tls_spki_sha256, alias)?;
        validate_sha256_hex("ed25519_pubkey_sha256", &peer.ed25519_pubkey_sha256, alias)?;
        for grant in &peer.inbound_grants {
            if grant.max_tier > BotCapTier::Act {
                return Err(ConfigError::Validation(format!(
                    "peer '{alias}' inbound grant {} max_tier cannot exceed 'act'",
                    grant.id
                )));
            }
            if grant.max_hops == 0 {
                return Err(ConfigError::Validation(format!(
                    "peer '{alias}' inbound grant {} max_hops must be >= 1",
                    grant.id
                )));
            }
            if require_expiry && grant.expires_at.is_none() {
                return Err(ConfigError::Validation(format!(
                    "peer '{alias}' inbound grant {} missing required expires_at",
                    grant.id
                )));
            }
            if let Some(exp) = &grant.expires_at {
                parse_rfc3339_unix_secs(exp.as_str()).map_err(ConfigError::Validation)?;
            }
            for target in &grant.target_bots {
                let slug = target.strip_prefix("bot:").ok_or_else(|| {
                    ConfigError::Validation(format!(
                        "peer '{alias}' inbound grant target '{target}' must start with 'bot:'"
                    ))
                })?;
                let Some(bot) = cfg.bots.get(slug) else {
                    return Err(ConfigError::Validation(format!(
                        "peer '{alias}' inbound grant references unknown bot '{target}'"
                    )));
                };
                if bot.contact == ContactVisibility::Internal {
                    return Err(ConfigError::Validation(format!(
                        "peer '{alias}' inbound grant cannot target internal bot '{target}'"
                    )));
                }
            }
            for caller in &grant.allowed_callers {
                pinned_remote_principals.insert((peer.host_id, caller.kind, caller.id));
            }
        }
        for grant in &peer.outbound_grants {
            if grant.max_hops == 0 {
                return Err(ConfigError::Validation(format!(
                    "peer '{alias}' outbound grant {} max_hops must be >= 1",
                    grant.id
                )));
            }
            if require_expiry && grant.expires_at.is_none() {
                return Err(ConfigError::Validation(format!(
                    "peer '{alias}' outbound grant {} missing required expires_at",
                    grant.id
                )));
            }
            if let Some(exp) = &grant.expires_at {
                parse_rfc3339_unix_secs(exp.as_str()).map_err(ConfigError::Validation)?;
            }
            for sender in &grant.sending_bots {
                validate_bot_ref(
                    &cfg,
                    sender,
                    &format!("peer '{alias}' outbound sending_bots"),
                )?;
            }
            for init in &grant.allowed_initiators {
                validate_subject_ref(
                    &cfg,
                    init,
                    &pinned_remote_principals,
                    &format!("peer '{alias}' outbound allowed_initiators"),
                )?;
            }
        }
    }

    // Validate Circle references and DAG acyclicity + max depth <= 8.
    for (circle_slug, circle) in &cfg.circles {
        for member in &circle.members {
            validate_subject_ref(
                &cfg,
                member,
                &pinned_remote_principals,
                &format!("circle '{circle_slug}' member"),
            )?;
        }
        for inc in &circle.includes {
            let Some(child) = inc.strip_prefix("circle:") else {
                return Err(ConfigError::Validation(format!(
                    "circle '{circle_slug}' include '{inc}' must start with 'circle:'"
                )));
            };
            if !cfg.circles.contains_key(child) {
                return Err(ConfigError::Validation(format!(
                    "circle '{circle_slug}' includes unknown circle '{inc}'"
                )));
            }
        }
    }
    validate_circle_dag(&cfg.circles)?;

    // Validate grants references.
    for grant in &cfg.grants.bot {
        for subj in &grant.subjects {
            validate_subject_ref(&cfg, subj, &pinned_remote_principals, "grants.bot.subjects")?;
        }
        for target in &grant.targets {
            validate_target_ref(&cfg, target, "grants.bot.targets")?;
        }
    }
    for grant in &cfg.grants.vault {
        for subj in &grant.subjects {
            validate_subject_ref(
                &cfg,
                subj,
                &pinned_remote_principals,
                "grants.vault.subjects",
            )?;
        }
        for vault in &grant.vaults {
            if !vault.starts_with("vault:") {
                return Err(ConfigError::Validation(format!(
                    "invalid vault ref '{vault}'; must start with 'vault:'"
                )));
            }
        }
    }

    // Validate bot policy references.
    for (slug, bot) in &cfg.bots {
        let ctx = format!("bots.{slug}.policy");
        for target in &bot.policy.upward {
            validate_subject_ref(&cfg, target, &pinned_remote_principals, &ctx)?;
        }
        for target in &bot.policy.lateral {
            validate_bot_ref(&cfg, target, &ctx)?;
        }
        for target in &bot.policy.downward {
            validate_bot_ref(&cfg, target, &ctx)?;
        }
        for approver in &bot.policy.approvers {
            validate_subject_ref(&cfg, approver, &pinned_remote_principals, &ctx)?;
        }
    }

    for (slug, ws) in &cfg.workspaces {
        let ctx = format!("workspaces.{slug}.viewers");
        for viewer in &ws.viewers {
            validate_subject_ref(&cfg, viewer, &pinned_remote_principals, &ctx)?;
        }
    }

    for (slug, proj) in &cfg.projects {
        let ctx = format!("projects.{slug}.viewers");
        for viewer in &proj.viewers {
            validate_subject_ref(&cfg, viewer, &pinned_remote_principals, &ctx)?;
        }
        if let Some(raw_lead) = proj.lead_bot.as_deref() {
            let bot_slug = raw_lead.strip_prefix("bot:").unwrap_or(raw_lead);
            let Some(bot) = cfg.bots.get(bot_slug) else {
                return Err(ConfigError::Validation(format!(
                    "projects.{slug}.lead_bot: unresolved bot '{raw_lead}'"
                )));
            };
            if bot.contact == ContactVisibility::Internal {
                return Err(ConfigError::Validation(format!(
                    "projects.{slug}.lead_bot: internal bot '{bot_slug}' cannot be a project lead (INV-AUTH-08)"
                )));
            }
        }
    }

    let _ = bot_ids_by_slug;
    Ok(cfg)
}

fn validate_sha256_hex(field: &str, value: &str, alias: &str) -> Result<(), ConfigError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ConfigError::Validation(format!(
            "peer '{alias}' field '{field}' must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn validate_bot_ref(cfg: &SomadConfig, raw: &str, ctx: &str) -> Result<(), ConfigError> {
    let Some(slug) = raw.strip_prefix("bot:") else {
        return Err(ConfigError::Validation(format!(
            "{ctx}: invalid bot reference '{raw}' (expected 'bot:<slug>')"
        )));
    };
    if !cfg.bots.contains_key(slug) {
        return Err(ConfigError::Validation(format!(
            "{ctx}: unresolved bot reference '{raw}'"
        )));
    }
    Ok(())
}

fn validate_target_ref(cfg: &SomadConfig, raw: &str, ctx: &str) -> Result<(), ConfigError> {
    if let Some(slug) = raw.strip_prefix("bot:") {
        if !cfg.bots.contains_key(slug) {
            return Err(ConfigError::Validation(format!(
                "{ctx}: unresolved bot target '{raw}'"
            )));
        }
        return Ok(());
    }
    if let Some(slug) = raw.strip_prefix("circle:") {
        if !cfg.circles.contains_key(slug) {
            return Err(ConfigError::Validation(format!(
                "{ctx}: unresolved circle target '{raw}'"
            )));
        }
        return Ok(());
    }
    Err(ConfigError::Validation(format!(
        "{ctx}: invalid target reference '{raw}' (expected 'bot:<slug>' or 'circle:<slug>')"
    )))
}

fn validate_subject_ref(
    cfg: &SomadConfig,
    raw: &str,
    pinned_remote: &BTreeSet<(Uuid, PrincipalKind, Uuid)>,
    ctx: &str,
) -> Result<(), ConfigError> {
    if let Some(rest) = raw.strip_prefix("circle:") {
        if cfg.circles.contains_key(rest) {
            return Ok(());
        }
        return Err(ConfigError::Validation(format!(
            "{ctx}: unresolved circle reference '{raw}'"
        )));
    }
    if let Some(rest) = raw.strip_prefix("human:") {
        if let Some((uuid_str, peer_alias)) = rest.split_once('@') {
            return validate_pinned_remote(
                cfg,
                PrincipalKind::Human,
                uuid_str,
                peer_alias,
                pinned_remote,
                ctx,
            );
        }
        if cfg
            .principals
            .get(rest)
            .is_some_and(|p| p.kind == PrincipalKind::Human)
        {
            return Ok(());
        }
        return Err(ConfigError::Validation(format!(
            "{ctx}: unresolved human principal '{raw}'"
        )));
    }
    if let Some(rest) = raw.strip_prefix("bot:") {
        if let Some((uuid_str, peer_alias)) = rest.split_once('@') {
            return validate_pinned_remote(
                cfg,
                PrincipalKind::Bot,
                uuid_str,
                peer_alias,
                pinned_remote,
                ctx,
            );
        }
        if cfg.bots.contains_key(rest)
            || cfg
                .principals
                .get(rest)
                .is_some_and(|p| p.kind == PrincipalKind::Bot)
        {
            return Ok(());
        }
        return Err(ConfigError::Validation(format!(
            "{ctx}: unresolved bot principal '{raw}'"
        )));
    }
    Err(ConfigError::Validation(format!(
        "{ctx}: invalid subject reference '{raw}'"
    )))
}

fn validate_pinned_remote(
    cfg: &SomadConfig,
    kind: PrincipalKind,
    uuid_str: &str,
    peer_alias: &str,
    pinned_remote: &BTreeSet<(Uuid, PrincipalKind, Uuid)>,
    ctx: &str,
) -> Result<(), ConfigError> {
    let Some(peer) = cfg.peers.get(peer_alias) else {
        return Err(ConfigError::Validation(format!(
            "{ctx}: unknown peer alias '{peer_alias}' in remote principal reference"
        )));
    };
    let uuid = Uuid::parse_str(uuid_str).map_err(|_| {
        ConfigError::Validation(format!(
            "{ctx}: remote principal must use a pinned UUID, got '{uuid_str}'"
        ))
    })?;
    if !pinned_remote.contains(&(peer.host_id, kind, uuid)) {
        return Err(ConfigError::Validation(format!(
            "{ctx}: remote principal '{uuid}@{peer_alias}' is not pinned in peers.{peer_alias}.inbound_grants"
        )));
    }
    Ok(())
}

/// Validates that `[circles]` forms a cycle-free DAG with depth `<= MAX_CIRCLE_DAG_DEPTH`.
fn validate_circle_dag(circles: &BTreeMap<String, CircleConfig>) -> Result<(), ConfigError> {
    fn dfs(
        slug: &str,
        circles: &BTreeMap<String, CircleConfig>,
        visiting: &mut BTreeSet<String>,
        memo_depth: &mut BTreeMap<String, usize>,
    ) -> Result<usize, ConfigError> {
        if let Some(&depth) = memo_depth.get(slug) {
            return Ok(depth);
        }
        if !visiting.insert(slug.to_owned()) {
            return Err(ConfigError::Validation(format!(
                "circle inclusion cycle detected involving 'circle:{slug}'"
            )));
        }
        let mut max_child_depth = 0usize;
        if let Some(cfg) = circles.get(slug) {
            for inc in &cfg.includes {
                let child = inc.strip_prefix("circle:").unwrap_or(inc.as_str());
                let child_depth = dfs(child, circles, visiting, memo_depth)?;
                max_child_depth = max_child_depth.max(child_depth + 1);
            }
        }
        visiting.remove(slug);
        if max_child_depth > MAX_CIRCLE_DAG_DEPTH {
            return Err(ConfigError::Validation(format!(
                "circle DAG depth {max_child_depth} exceeds maximum {MAX_CIRCLE_DAG_DEPTH} at 'circle:{slug}'"
            )));
        }
        memo_depth.insert(slug.to_owned(), max_child_depth);
        Ok(max_child_depth)
    }

    let mut visiting = BTreeSet::new();
    let mut memo_depth = BTreeMap::new();
    for slug in circles.keys() {
        let _ = dfs(slug, circles, &mut visiting, &mut memo_depth)?;
    }
    Ok(())
}

/// Builds a canonical `HostId` from config.
pub fn config_host_id(cfg: &SomadConfig) -> HostId {
    HostId::from_uuid(cfg.host.id)
}

/// Resolves a harness name string (built-in kind or named profile in `[harnesses.profiles]`).
pub fn resolve_builtin_harness_kind(name: &str) -> Option<HarnessKindConfig> {
    match name {
        "deterministic" => Some(HarnessKindConfig::Deterministic),
        "antigravity" => Some(HarnessKindConfig::Antigravity),
        "codex" => Some(HarnessKindConfig::Codex),
        "claude_code" => Some(HarnessKindConfig::ClaudeCode),
        "opencode" => Some(HarnessKindConfig::Opencode),
        "mistral_vibe" => Some(HarnessKindConfig::MistralVibe),
        _ => None,
    }
}

fn xdg_dir(env_var: &str, fallback_suffix: &str) -> PathBuf {
    if let Some(val) = std::env::var_os(env_var)
        && !val.is_empty()
    {
        let p = PathBuf::from(val);
        if p.is_absolute() {
            return p.join("soma");
        }
    }
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join(fallback_suffix).join("soma")
}

/// Returns the pure XDG config directory (`$XDG_CONFIG_HOME/soma` or `$HOME/.config/soma`).
pub fn default_config_dir() -> PathBuf {
    xdg_dir("XDG_CONFIG_HOME", ".config")
}

/// Returns the pure XDG data directory (`$XDG_DATA_HOME/soma` or `$HOME/.local/share/soma`).
pub fn default_data_dir() -> PathBuf {
    xdg_dir("XDG_DATA_HOME", ".local/share")
}

/// Returns the pure XDG state directory (`$XDG_STATE_HOME/soma` or `$HOME/.local/state/soma`).
pub fn default_state_dir() -> PathBuf {
    xdg_dir("XDG_STATE_HOME", ".local/state")
}

/// Returns the pure XDG cache directory (`$XDG_CACHE_HOME/soma` or `$HOME/.cache/soma`).
pub fn default_cache_dir() -> PathBuf {
    xdg_dir("XDG_CACHE_HOME", ".cache")
}

/// Returns the pure XDG runtime directory (`$XDG_RUNTIME_DIR/soma`, falling back to
/// `$XDG_STATE_HOME/soma/run` when `XDG_RUNTIME_DIR` is unset or relative, as on macOS).
pub fn default_runtime_dir() -> PathBuf {
    if let Some(val) = std::env::var_os("XDG_RUNTIME_DIR")
        && !val.is_empty()
    {
        let p = PathBuf::from(val);
        if p.is_absolute() {
            return p.join("soma");
        }
    }
    default_state_dir().join("run")
}

/// Returns the default pure XDG config path for `somad.toml` (`ADR-0009`).
///
/// Always resolves to `$XDG_CONFIG_HOME/soma/somad.toml` or `$HOME/.config/soma/somad.toml`.
pub fn default_xdg_config_path() -> PathBuf {
    default_config_dir().join("somad.toml")
}

/// Serializes a `SomadConfig` to pretty TOML via `toml::Value` so sub-tables before scalars
/// (such as `BotConfig`) never trigger `ValueAfterTable`.
pub fn serialize_config_toml(cfg: &SomadConfig) -> Result<String, ConfigError> {
    let value = toml::Value::try_from(cfg).map_err(|e| ConfigError::Serialize(e.to_string()))?;
    toml::to_string_pretty(&value).map_err(|e| ConfigError::Serialize(e.to_string()))
}

/// Returns `true` when `key` is forbidden in provider override `env` maps.
pub fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("SOMA_")
        || upper.starts_with("ENGRAM_")
        || matches!(
            upper.as_str(),
            "BASH_ENV" | "ENV" | "CDPATH" | "IFS" | "PROMPT_COMMAND"
        )
}

/// Validates a provider command override (`command` or `bin`/`acp_bin`).
///
/// Enforces fail-closed path policy: command must be either an absolute path or a bare
/// executable name containing zero path separators (no `./`, `../`, or `dir/bin`), preventing
/// worktree-relative hijacking (`TB-2`).
pub fn validate_provider_command(cmd: &str, ctx: &str) -> Result<(), ConfigError> {
    if cmd.is_empty() {
        return Err(ConfigError::Validation(format!("{ctx} must not be empty")));
    }
    if cmd.trim() != cmd {
        return Err(ConfigError::Validation(format!(
            "{ctx} must not have leading or trailing whitespace"
        )));
    }
    if cmd.chars().any(|c| c == '\0' || c.is_ascii_control()) {
        return Err(ConfigError::Validation(format!(
            "{ctx} must not contain NUL or control characters"
        )));
    }
    if cmd == "." || cmd == ".." {
        return Err(ConfigError::Validation(format!(
            "{ctx} must not be '.' or '..'"
        )));
    }
    let path = Path::new(cmd);
    if !path.is_absolute() && (cmd.contains('/') || cmd.contains('\\')) {
        return Err(ConfigError::Validation(format!(
            "{ctx} '{cmd}' must be an absolute path or a bare executable name (relative paths with separators are forbidden)"
        )));
    }
    Ok(())
}

/// Validates a [`ProviderOverrideConfig`] table (command, args, env).
pub fn validate_provider_override(
    ov: &ProviderOverrideConfig,
    ctx: &str,
) -> Result<(), ConfigError> {
    if let Some(ref cmd) = ov.command {
        validate_provider_command(cmd, &format!("{ctx}.command"))?;
    }
    if let Some(ref args) = ov.args {
        for (idx, arg) in args.iter().enumerate() {
            if arg.contains('\0') {
                return Err(ConfigError::Validation(format!(
                    "{ctx}.args[{idx}] must not contain NUL bytes"
                )));
            }
        }
    }
    for (key, val) in &ov.env {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(ConfigError::Validation(format!(
                "{ctx}.env contains invalid key '{key}'"
            )));
        }
        if val.contains('\0') {
            return Err(ConfigError::Validation(format!(
                "{ctx}.env.{key} must not contain NUL bytes"
            )));
        }
        if is_forbidden_env_key(key) {
            return Err(ConfigError::Validation(format!(
                "{ctx}.env forbids key '{key}'"
            )));
        }
    }
    Ok(())
}

fn apply_provider_override(target: &mut HarnessProfileConfig, ov: &ProviderOverrideConfig) {
    if let Some(ref cmd) = ov.command {
        target.command = Some(cmd.clone());
        target.bin = None;
        target.acp_bin = None;
    }
    if let Some(ref args) = ov.args {
        target.args = Some(args.clone());
    }
    if let Some(ref model) = ov.model {
        target.model = Some(model.clone());
    }
    for (k, v) in &ov.env {
        target.env.insert(k.clone(), v.clone());
    }
}

fn apply_scoped_override(
    cfg: &SomadConfig,
    target: &mut HarnessProfileConfig,
    ov: &ScopedHarnessOverrideConfig,
) {
    if let Some(ref harness_name) = ov.harness {
        let (base, named_ov) = resolve_named_base_profile(cfg, harness_name);
        target.kind = base.kind;
        if let Some(m) = base.model {
            target.model = Some(m);
        }
        if let Some(nov) = named_ov {
            apply_provider_override(target, &nov);
        }
    }
    if let Some(ref model) = ov.model {
        target.model = Some(model.clone());
    }
    if let Some(ref pov) = ov.provider {
        apply_provider_override(target, pov);
    }
}

fn split_profile_override(
    p: &HarnessProfileConfig,
) -> (HarnessProfileConfig, ProviderOverrideConfig) {
    let ov = ProviderOverrideConfig {
        command: p.command.clone(),
        args: p.args.clone(),
        model: p.model.clone(),
        env: p.env.clone(),
    };
    let mut base = p.clone();
    base.command = None;
    base.args = None;
    base.model = None;
    base.env.clear();
    (base, ov)
}

fn resolve_named_base_profile(
    cfg: &SomadConfig,
    name: &str,
) -> (HarnessProfileConfig, Option<ProviderOverrideConfig>) {
    if let Some(p) = cfg.harnesses.profiles.get(name) {
        let (base, ov) = split_profile_override(p);
        (base, Some(ov))
    } else {
        (
            HarnessProfileConfig {
                kind: resolve_builtin_harness_kind(name).unwrap_or_default(),
                ..HarnessProfileConfig::default()
            },
            None,
        )
    }
}

/// Resolves the effective [`HarnessProfileConfig`] for `bot_slug` using deterministic
/// 3-layer inheritance:
///
/// Harness selector precedence:
/// `bot.harness` → `bot.profile` (`profiles.<p>.harness`) → `harnesses.default` → `deterministic`.
///
/// Provider override fold order (higher layer wins):
/// 1. `harnesses.provider`
/// 2. `harnesses.providers.<kind>`
/// 3. named base `[harnesses.profiles.<name>]` (`command`, `args`, `env`)
/// 4. `profiles.<p>.provider`
/// 5. `profiles.<p>.providers.<kind>`
/// 6. inline `bot.harness` (`command`, `args`, `env`)
/// 7. `bot.provider`
pub fn resolve_bot_harness_profile(cfg: &SomadConfig, bot_slug: &str) -> HarnessProfileConfig {
    let bot = cfg.bots.get(bot_slug);
    let profile_defaults = bot
        .and_then(|b| b.profile.as_deref())
        .and_then(|p| cfg.profiles.get(p));

    let mut named_base_override: Option<ProviderOverrideConfig> = None;
    let mut inline_override: Option<ProviderOverrideConfig> = None;

    let mut effective = if let Some(sel) = bot.and_then(|b| b.harness.as_ref()) {
        match sel {
            BotHarnessSelection::Inline(p) => {
                let (base, ov) = split_profile_override(p);
                inline_override = Some(ov);
                base
            }
            BotHarnessSelection::Name(name) => {
                let (base, ov) = resolve_named_base_profile(cfg, name);
                named_base_override = ov;
                base
            }
        }
    } else if let Some(prof_harness) = profile_defaults.and_then(|p| p.harness.as_deref()) {
        let (base, ov) = resolve_named_base_profile(cfg, prof_harness);
        named_base_override = ov;
        base
    } else if let Some(ref default_name) = cfg.harnesses.default {
        let (base, ov) = resolve_named_base_profile(cfg, default_name);
        named_base_override = ov;
        base
    } else {
        HarnessProfileConfig::default()
    };

    let kind = effective.kind;

    if let Some(ref ov) = cfg.harnesses.provider {
        apply_provider_override(&mut effective, ov);
    }
    if let Some(ov) = cfg.harnesses.providers.get(&kind) {
        apply_provider_override(&mut effective, ov);
    }
    if let Some(ref ov) = named_base_override {
        apply_provider_override(&mut effective, ov);
    }
    if let Some(prof) = profile_defaults {
        if let Some(ref ov) = prof.provider {
            apply_provider_override(&mut effective, ov);
        }
        if let Some(ov) = prof.providers.get(&kind) {
            apply_provider_override(&mut effective, ov);
        }
    }
    if let Some(ref ov) = inline_override {
        apply_provider_override(&mut effective, ov);
    }
    if let Some(ov) = bot.and_then(|b| b.provider.as_ref()) {
        apply_provider_override(&mut effective, ov);
    }

    effective
}

/// Resolves the effective [`HarnessProfileConfig`] using 5-layer precedence for Team Leads:
/// 1. Global `[harnesses]`
/// 2. Profile `[profiles.<profile_slug>]`
/// 3. Per-bot (`Main chat`) `[bots.<bot_slug>]`
/// 4. Lead internal-thread default `[bots.<bot_slug>.internal_routing_provider]` (when `is_internal_routing`)
/// 5. Per-`(profile, lead, project)` `[profiles.<profile_slug>.bots.<bot_slug>.internal_routing_projects.<project_slug>]`
pub fn resolve_scoped_bot_harness_profile(
    cfg: &SomadConfig,
    bot_slug: &str,
    active_profile_slug: Option<&str>,
    project_slug: Option<&str>,
    is_internal_routing: bool,
) -> HarnessProfileConfig {
    let mut effective = resolve_bot_harness_profile(cfg, bot_slug);
    if !is_internal_routing {
        return effective;
    }
    let bot = cfg.bots.get(bot_slug);
    if let Some(ov) = bot.and_then(|b| b.internal_routing_provider.as_ref()) {
        apply_scoped_override(cfg, &mut effective, ov);
    }
    let prof_slug = active_profile_slug.or_else(|| bot.and_then(|b| b.profile.as_deref()));
    if let (Some(ps), Some(proj)) = (prof_slug, project_slug)
        && let Some(ov) = cfg
            .profiles
            .get(ps)
            .and_then(|p| p.bots.get(bot_slug))
            .and_then(|b| b.internal_routing_projects.get(proj))
    {
        apply_scoped_override(cfg, &mut effective, ov);
    }
    effective
}

/// Deterministic fallback Profile ID for a host when `[profiles]` is empty.
pub fn default_profile_id(host_id: Uuid) -> Uuid {
    Uuid::new_v5(&host_id, b"profile:default")
}

/// Deterministic fallback Space ID for a host when a Profile declares no Spaces.
pub fn default_space_id(host_id: Uuid) -> Uuid {
    Uuid::new_v5(&host_id, b"space:default")
}

/// Deterministic Profile ID from slug when `id` is omitted in TOML.
pub fn derive_profile_id(host_id: Uuid, slug: &str) -> Uuid {
    Uuid::new_v5(&host_id, format!("profile:{slug}").as_bytes())
}

fn validate_harness_name(
    name: &str,
    profiles: &BTreeMap<String, HarnessProfileConfig>,
    ctx: &str,
) -> Result<(), ConfigError> {
    if resolve_builtin_harness_kind(name).is_some() || profiles.contains_key(name) {
        return Ok(());
    }
    Err(ConfigError::Validation(format!(
        "{ctx}: unknown harness '{name}' (expected one of deterministic, antigravity, codex, claude_code, opencode, mistral_vibe, or a key in [harnesses.profiles])"
    )))
}

fn validate_harness_profile(profile: &HarnessProfileConfig, ctx: &str) -> Result<(), ConfigError> {
    if let Some(ref cmd) = profile.command {
        validate_provider_command(cmd, &format!("{ctx}.command"))?;
    }
    if let Some(ref bin) = profile.bin {
        validate_provider_command(&bin.to_string_lossy(), &format!("{ctx}.bin"))?;
    }
    if let Some(ref acp_bin) = profile.acp_bin {
        validate_provider_command(&acp_bin.to_string_lossy(), &format!("{ctx}.acp_bin"))?;
    }
    if let Some(ref args) = profile.args {
        for (idx, arg) in args.iter().enumerate() {
            if arg.contains('\0') {
                return Err(ConfigError::Validation(format!(
                    "{ctx}.args[{idx}] must not contain NUL bytes"
                )));
            }
        }
    }
    for (idx, arg) in profile.extra_args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(ConfigError::Validation(format!(
                "{ctx}.extra_args[{idx}] must not contain NUL bytes"
            )));
        }
    }
    if let Some(secs) = profile.timeout_secs
        && secs == 0
    {
        return Err(ConfigError::Validation(format!(
            "{ctx}.timeout_secs must be >= 1"
        )));
    }
    if let Some(turns) = profile.max_turns
        && turns == 0
    {
        return Err(ConfigError::Validation(format!(
            "{ctx}.max_turns must be >= 1"
        )));
    }
    if let Some(budget) = profile.max_budget_usd
        && (!budget.is_finite() || budget < 0.0)
    {
        return Err(ConfigError::Validation(format!(
            "{ctx}.max_budget_usd must be finite and >= 0.0"
        )));
    }
    for (key, val) in &profile.env {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(ConfigError::Validation(format!(
                "{ctx}.env contains invalid key '{key}'"
            )));
        }
        if val.contains('\0') {
            return Err(ConfigError::Validation(format!(
                "{ctx}.env.{key} must not contain NUL bytes"
            )));
        }
        if is_forbidden_env_key(key) {
            return Err(ConfigError::Validation(format!(
                "{ctx}.env forbids key '{key}'"
            )));
        }
    }
    Ok(())
}
