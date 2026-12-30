//! `somad.toml` configuration schema, validation, and deterministic `mode = "personal"` compilation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};
use synapse::ids::{AgentSlug, DaemonName, HostId, Timestamp};
use synapse::somad::{ExecutionMode, SquadMode};
use synapse::visibility::ContactVisibility;
use uuid::Uuid;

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
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub principals: BTreeMap<String, PrincipalConfig>,
    #[serde(default)]
    pub circles: BTreeMap<String, CircleConfig>,
    #[serde(default)]
    pub grants: GrantsConfig,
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

/// Optional `[engram.prime_budget]` overrides for standing/cued/recent token budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrimeBudgetConfig {
    #[serde(default = "default_prime_standing")]
    pub standing: u32,
    #[serde(default = "default_prime_cued")]
    pub cued: u32,
    #[serde(default = "default_prime_recent")]
    pub recent: u32,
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

impl Default for PrimeBudgetConfig {
    fn default() -> Self {
        Self {
            standing: default_prime_standing(),
            cued: default_prime_cued(),
            recent: default_prime_recent(),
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

/// `[harnesses]` top-level section.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessesConfig {
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, HarnessProfileConfig>,
}

/// Reusable named profile (`[harnesses.profiles.<name>]`) or inline `bots.<slug>.harness` table.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessProfileConfig {
    pub kind: HarnessKindConfig,
    #[serde(default)]
    pub bin: Option<PathBuf>,
    #[serde(default)]
    pub acp_bin: Option<PathBuf>,
    #[serde(default)]
    pub transport: HarnessTransportConfig,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub effort: Option<String>,
    #[serde(default)]
    pub permission_mode: HarnessPermissionMode,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub max_turns: Option<u32>,
    #[serde(default)]
    pub max_budget_usd: Option<f64>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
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
    pub policy: BotPolicyConfig,
    #[serde(default)]
    pub harness: Option<BotHarnessSelection>,
    #[serde(default)]
    pub display_name: Option<String>,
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
    #[serde(default, deserialize_with = "deserialize_optional_toml_timestamp")]
    pub expires_at: Option<Timestamp>,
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
    #[serde(default)]
    pub viewers: Vec<String>,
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

/// Generates a minimal default `mode = "personal"` `somad.toml` for `soma up`.
pub fn default_personal_config_toml(state_dir: &Path, daemon_name: &str) -> String {
    let host_id = Uuid::now_v7();
    let bot_id = Uuid::now_v7();
    let key_file = state_dir.join("keys/host.ed25519");
    let unix_sock = state_dir.join("run/somad.sock");
    let engram_sock = state_dir.join("run/engramd.sock");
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
    for (name, profile) in &raw.harnesses.profiles {
        validate_harness_profile(profile, &format!("harnesses.profiles.{name}"))?;
    }
    for (slug, bot) in &raw.bots {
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

        // Collect all declared vaults referenced by bots for owner grants.
        let mut all_vaults = BTreeSet::new();
        for bot in cfg.bots.values() {
            for vault_ref in bot.vaults.keys() {
                all_vaults.insert(vault_ref.clone());
            }
            all_vaults.insert(format!("vault:mind-{}", bot.id));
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

/// Resolves the effective [`HarnessProfileConfig`] for `bot_slug`.
pub fn resolve_bot_harness_profile(cfg: &SomadConfig, bot_slug: &str) -> HarnessProfileConfig {
    let selection = cfg.bots.get(bot_slug).and_then(|b| b.harness.as_ref());
    if let Some(sel) = selection {
        return match sel {
            BotHarnessSelection::Inline(p) => (**p).clone(),
            BotHarnessSelection::Name(name) => {
                if let Some(p) = cfg.harnesses.profiles.get(name) {
                    p.clone()
                } else {
                    HarnessProfileConfig {
                        kind: resolve_builtin_harness_kind(name).unwrap_or_default(),
                        ..HarnessProfileConfig::default()
                    }
                }
            }
        };
    }
    if let Some(ref default_name) = cfg.harnesses.default {
        if let Some(p) = cfg.harnesses.profiles.get(default_name) {
            return p.clone();
        }
        return HarnessProfileConfig {
            kind: resolve_builtin_harness_kind(default_name).unwrap_or_default(),
            ..HarnessProfileConfig::default()
        };
    }
    HarnessProfileConfig::default()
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
    for key in profile.env.keys() {
        let upper = key.to_ascii_uppercase();
        if upper == "LD_PRELOAD"
            || upper.starts_with("LD_")
            || upper.starts_with("DYLD_")
            || upper.starts_with("SOMA_")
        {
            return Err(ConfigError::Validation(format!(
                "{ctx}.env forbids key '{key}'"
            )));
        }
    }
    Ok(())
}
