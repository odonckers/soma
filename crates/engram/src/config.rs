//! `engram.toml` schema v1 configuration parsing, validation, and `owner.json` bootstrap.
//!
//! Aligns with `docs/architecture/authorization.md` §2.2–2.6.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use synapse::engram::{
    DEFAULT_GLOSSARY_PRIORITY, DataClassification, GlossaryTier, VaultId, VaultKind, VaultPerm,
};
use synapse::ids::{DaemonName, HostId, PersonId, Timestamp, WorkspaceId};
use uuid::Uuid;

/// Maximum permitted `ScopeAssertion` TTL in seconds (`docs/architecture/authorization.md` §2.2).
pub const MAX_ASSERTION_TTL_SECS: u64 = 60;

fn xdg_engram_dir(env_var: &str, fallback_suffix: &str) -> PathBuf {
    if let Some(val) = std::env::var_os(env_var)
        && !val.is_empty()
    {
        let p = PathBuf::from(val);
        if p.is_absolute() {
            return p.join("soma").join("engram");
        }
    }
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join(fallback_suffix).join("soma").join("engram")
}

/// Returns `$XDG_STATE_HOME/soma/engram` (default `$HOME/.local/state/soma/engram`).
pub fn default_engram_state_dir() -> PathBuf {
    xdg_engram_dir("XDG_STATE_HOME", ".local/state")
}

/// Returns `$XDG_DATA_HOME/soma/engram` (default `$HOME/.local/share/soma/engram`).
pub fn default_engram_data_dir() -> PathBuf {
    xdg_engram_dir("XDG_DATA_HOME", ".local/share")
}

/// Returns `$XDG_CACHE_HOME/soma/engram` (default `$HOME/.cache/soma/engram`).
pub fn default_engram_cache_dir() -> PathBuf {
    xdg_engram_dir("XDG_CACHE_HOME", ".cache")
}

/// Errors returned when loading or validating `engram.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Deployment posture mode (`docs/architecture/authorization.md` §2.2–2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngramMode {
    #[default]
    Personal,
    Standard,
    Organization,
}

/// Top-level `engram.toml` configuration (schema v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngramConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub mode: EngramMode,
    pub server: ServerConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub trust: TrustConfig,
    #[serde(default)]
    pub vaults: BTreeMap<String, VaultConfig>,
    #[serde(default)]
    pub grants: GrantsConfig,
}

/// `[server]` section of `engram.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub id: Uuid,
    pub name: DaemonName,
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub listen_unix: Option<PathBuf>,
    #[serde(default)]
    pub listen_tcp: Vec<String>,
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    #[serde(default)]
    pub tls_client_ca: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub require_client_mtls_on_tcp: bool,
}

/// `[audit]` section of `engram.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub decisions_log: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub hash_chained: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            decisions_log: None,
            hash_chained: true,
        }
    }
}

/// `[trust]` section of `engram.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    #[serde(default)]
    pub issuers: BTreeMap<String, IssuerConfig>,
}

/// `[trust.issuers.<alias>]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerConfig {
    pub host_id: HostId,
    pub ed25519_pubkey_sha256: String,
    #[serde(default = "default_ttl")]
    pub max_assertion_ttl_secs: u64,
}

/// Vault write policy (`docs/architecture/authorization.md` §2.2 & §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WritePolicy {
    #[default]
    AutoWithinAudience,
    RequireApproval,
}

/// `[vaults.<slug>]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    pub id: VaultId,
    pub kind: VaultKind,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_true")]
    pub indexed: bool,
    #[serde(default)]
    pub max_classification: DataClassification,
    #[serde(default)]
    pub write_policy: WritePolicy,
    #[serde(default)]
    pub required_approver_circles: Vec<String>,
    #[serde(default)]
    pub allowed_issuers: Vec<HostId>,
    #[serde(default)]
    pub repo_memory_dir: Option<String>,
    #[serde(default)]
    pub publish_gate: Option<String>,
    #[serde(default)]
    pub glossary_tier: Option<GlossaryTier>,
    #[serde(default = "default_glossary_priority")]
    pub glossary_priority: u16,
}

fn default_glossary_priority() -> u16 {
    DEFAULT_GLOSSARY_PRIORITY
}

impl VaultConfig {
    /// Derives the effective [`GlossaryTier`] for shared terminology resolution.
    ///
    /// Returns `None` for `VaultKind::AgentMind` (private bot scratch notes are excluded
    /// from shared glossaries per `SOMA-SPEC-TERMINOLOGY` §2.1).
    pub fn effective_glossary_tier(&self, mode: EngramMode) -> Option<GlossaryTier> {
        if self.kind == VaultKind::AgentMind {
            return None;
        }
        if let Some(tier) = self.glossary_tier {
            return Some(tier);
        }
        if self.kind == VaultKind::WorkspaceDocs || self.workspace_id.is_some() {
            return Some(GlossaryTier::Workspace);
        }
        match mode {
            EngramMode::Organization => Some(GlossaryTier::CircleOrg),
            EngramMode::Standard => Some(GlossaryTier::Family),
            EngramMode::Personal => Some(GlossaryTier::Personal),
        }
    }
}

/// `[grants]` section of `engram.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantsConfig {
    #[serde(default)]
    pub tokens: BTreeMap<String, TokenGrantConfig>,
}

/// `[grants.tokens.<name>]` static token grant for standalone `engramd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenGrantConfig {
    pub id: Uuid,
    pub principal_id: String,
    pub token_sha256: String,
    #[serde(default)]
    pub vaults: BTreeMap<VaultId, BTreeSet<VaultPerm>>,
    #[serde(default)]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default)]
    pub max_classification: DataClassification,
    #[serde(default)]
    pub expires_at: Option<Timestamp>,
    #[serde(default)]
    pub read_only: bool,
}

/// Local owner identity persisted at `<state_dir>/owner.json` (`0600`) in `mode = "personal"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerIdentity {
    pub owner_id: PersonId,
    pub uid: u32,
}

impl OwnerIdentity {
    /// Returns the canonical principal identifier string (`person:<uuid>`).
    pub fn principal_id(&self) -> String {
        format!("person:{}", self.owner_id)
    }
}

fn default_true() -> bool {
    true
}

fn default_ttl() -> u64 {
    MAX_ASSERTION_TTL_SECS
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl EngramConfig {
    /// Parses and validates an `engram.toml` document from a string.
    pub fn parse_toml(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self =
            toml::from_str(raw).map_err(|e| ConfigError(format!("invalid TOML: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads, parses, and validates an `engram.toml` file from disk.
    pub fn load_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("failed to read {}: {e}", path.display())))?;
        Self::parse_toml(&raw)
    }

    /// Validates schema version, security posture, uniqueness, and per-vault constraints.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != 1 {
            return Err(ConfigError(format!(
                "unsupported schema_version {}; expected 1",
                self.schema_version
            )));
        }

        if self.mode == EngramMode::Organization && !self.server.require_client_mtls_on_tcp {
            return Err(ConfigError(
                "require_client_mtls_on_tcp must be true in mode = \"organization\"".to_owned(),
            ));
        }

        if !self.server.listen_tcp.is_empty()
            && (self.server.tls_cert.is_none() || self.server.tls_key.is_none())
        {
            return Err(ConfigError(
                "listen_tcp requires both tls_cert and tls_key".to_owned(),
            ));
        }

        let mut seen_issuers = BTreeSet::new();
        for (alias, issuer) in &self.trust.issuers {
            if !is_lower_hex_64(&issuer.ed25519_pubkey_sha256) {
                return Err(ConfigError(format!(
                    "trust.issuers.{alias}.ed25519_pubkey_sha256 must be 64 lowercase hex chars"
                )));
            }
            if issuer.max_assertion_ttl_secs == 0
                || issuer.max_assertion_ttl_secs > MAX_ASSERTION_TTL_SECS
            {
                return Err(ConfigError(format!(
                    "trust.issuers.{alias}.max_assertion_ttl_secs must be in 1..={MAX_ASSERTION_TTL_SECS}"
                )));
            }
            if !seen_issuers.insert(issuer.host_id) {
                return Err(ConfigError(format!(
                    "duplicate issuer host_id {}",
                    issuer.host_id
                )));
            }
        }

        let mut seen_vault_ids = BTreeSet::new();
        for (slug, vault) in &self.vaults {
            if !seen_vault_ids.insert(vault.id) {
                return Err(ConfigError(format!(
                    "duplicate vault id {} on vaults.{slug}",
                    vault.id
                )));
            }
            match vault.kind {
                VaultKind::MountedDir => {
                    if vault.path.is_none() {
                        return Err(ConfigError(format!(
                            "vaults.{slug} (mounted_dir) requires path"
                        )));
                    }
                }
                VaultKind::WorkspaceDocs => {
                    if vault.workspace_id.is_none() {
                        return Err(ConfigError(format!(
                            "vaults.{slug} (workspace_docs) requires workspace_id"
                        )));
                    }
                }
                VaultKind::AgentMind | VaultKind::SharedMind => {}
            }
            if vault.kind == VaultKind::AgentMind && vault.glossary_tier.is_some() {
                return Err(ConfigError(format!(
                    "vaults.{slug} (agent_mind) must not set glossary_tier"
                )));
            }
        }

        let mut seen_token_ids = BTreeSet::new();
        let mut seen_token_hashes = BTreeSet::new();
        for (name, token) in &self.grants.tokens {
            if !seen_token_ids.insert(token.id) {
                return Err(ConfigError(format!(
                    "duplicate token id {} on grants.tokens.{name}",
                    token.id
                )));
            }
            if !is_lower_hex_64(&token.token_sha256) {
                return Err(ConfigError(format!(
                    "grants.tokens.{name}.token_sha256 must be 64 lowercase hex chars"
                )));
            }
            if !seen_token_hashes.insert(token.token_sha256.clone()) {
                return Err(ConfigError(format!(
                    "duplicate token_sha256 on grants.tokens.{name}"
                )));
            }
            if self.mode == EngramMode::Organization && token.expires_at.is_none() {
                return Err(ConfigError(format!(
                    "grants.tokens.{name}.expires_at is mandatory in mode = \"organization\""
                )));
            }
        }

        Ok(())
    }

    /// Resolves the effective state directory (`$XDG_STATE_HOME/soma/engram` by default).
    pub fn effective_state_dir(&self, _config_dir: Option<&Path>) -> PathBuf {
        if let Some(dir) = &self.server.state_dir {
            return dir.clone();
        }
        default_engram_state_dir()
    }

    /// Resolves the effective data directory for durable Markdown Vaults.
    ///
    /// Uses `server.data_dir`, else `<explicit server.state_dir>` for self-contained test
    /// sandboxes, else `$XDG_DATA_HOME/soma/engram`.
    pub fn effective_data_dir(&self) -> PathBuf {
        if let Some(dir) = &self.server.data_dir {
            return dir.clone();
        }
        if let Some(dir) = &self.server.state_dir {
            return dir.clone();
        }
        default_engram_data_dir()
    }

    /// Resolves the effective cache directory for strictly disposable `.idx` caches.
    ///
    /// Uses `server.cache_dir`, else `<explicit server.state_dir>/cache` for self-contained
    /// test sandboxes, else `$XDG_CACHE_HOME/soma/engram`.
    pub fn effective_cache_dir(&self) -> PathBuf {
        if let Some(dir) = &self.server.cache_dir {
            return dir.clone();
        }
        if let Some(dir) = &self.server.state_dir {
            return dir.join("cache");
        }
        default_engram_cache_dir()
    }

    /// Finds a configured vault by its `VaultId`.
    pub fn vault_by_id(&self, id: VaultId) -> Option<(&str, &VaultConfig)> {
        self.vaults
            .iter()
            .find(|(_, v)| v.id == id)
            .map(|(k, v)| (k.as_str(), v))
    }

    /// Finds a configured issuer by its `HostId`.
    pub fn issuer_by_host_id(&self, host_id: HostId) -> Option<(&str, &IssuerConfig)> {
        self.trust
            .issuers
            .iter()
            .find(|(_, i)| i.host_id == host_id)
            .map(|(k, v)| (k.as_str(), v))
    }

    /// Verifies a plaintext bearer token against `[grants.tokens]` in constant time.
    pub fn verify_bearer_token(&self, token: &str) -> Option<(&str, &TokenGrantConfig)> {
        let actual_hex = sha256_hex(token.as_bytes());
        let mut matched: Option<(&str, &TokenGrantConfig)> = None;
        for (name, grant) in &self.grants.tokens {
            if constant_time_eq(&grant.token_sha256, &actual_hex) {
                matched = Some((name.as_str(), grant));
            }
        }
        matched
    }
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time string equality check.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Loads or initializes `<state_dir>/owner.json` (`0600`, `UUIDv7` bound to effective UID).
pub fn load_or_create_owner_identity(state_dir: &Path) -> Result<OwnerIdentity, ConfigError> {
    fs::create_dir_all(state_dir)
        .map_err(|e| ConfigError(format!("failed to create state_dir: {e}")))?;
    let uid = rustix::process::geteuid().as_raw();
    let owner_path = state_dir.join("owner.json");
    if owner_path.exists() {
        let raw = fs::read_to_string(&owner_path)
            .map_err(|e| ConfigError(format!("failed to read owner.json: {e}")))?;
        let identity: OwnerIdentity = serde_json::from_str(&raw)
            .map_err(|e| ConfigError(format!("invalid owner.json: {e}")))?;
        if identity.uid != uid {
            return Err(ConfigError(format!(
                "owner.json uid mismatch: file uid {}, current euid {uid}",
                identity.uid
            )));
        }
        return Ok(identity);
    }

    let identity = OwnerIdentity {
        owner_id: PersonId::from_uuid(Uuid::now_v7()),
        uid,
    };
    let tmp_path = state_dir.join("owner.json.tmp");
    let json = serde_json::to_vec_pretty(&identity)
        .map_err(|e| ConfigError(format!("serialize owner.json: {e}")))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| ConfigError(format!("create owner.json.tmp: {e}")))?;
    file.write_all(&json)
        .and_then(|()| file.sync_all())
        .map_err(|e| ConfigError(format!("write owner.json.tmp: {e}")))?;
    fs::rename(&tmp_path, &owner_path)
        .map_err(|e| ConfigError(format!("rename owner.json: {e}")))?;
    if let Ok(dir) = fs::File::open(state_dir) {
        let _ = dir.sync_all();
    }
    Ok(identity)
}
