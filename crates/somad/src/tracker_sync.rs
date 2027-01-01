//! Tracker OBO evaluation, inbound `T4UntrustedExternal` quarantine, disposable cache,
//! and per-project coalesced sync coordinator (`ADR-0010` Stage 1).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use soma_trackers::SharedTrackerProvider;
use synapse::engram::authz::IntegrityTier as WireIntegrityTier;
use synapse::ids::{BotId, CommandId, IssueId, PersonId, ProjectId, Timestamp};
use synapse::somad::{IssueComment, IssuePriority, IssueRecord};
use synapse::tracker::{
    CommentVisibility, ExternalAuthor, ExternalCreateIntentState, ExternalCreateIntentSummary,
    NormalizedChangeEvent, NormalizedTask, TrackerHealth, TrackerHealthState, TrackerPermWire,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::authz::{AuthPrincipal, CompiledPolicy, IntegrityTier, TaintLabel};
use crate::config::{BotCapTier, TrackerPerm};

/// Durable draft payload persisted inside [`ExternalCreateIntentRecord`] before posting upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCreateIntentDraft {
    pub title: String,
    pub description: String,
    pub priority: IssuePriority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<IssueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<u32>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub human_assignees: Vec<PersonId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_assignee: Option<BotId>,
}

/// Durable two-phase `ExternalCreateIntent` stored in `somad`'s WAL (`~/.local/state/soma/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCreateIntentRecord {
    pub intent_id: Uuid,
    pub principal_uuid: Uuid,
    pub principal_id: String,
    pub command_id: CommandId,
    pub request_digest: String,
    pub tracker_alias: String,
    pub project_id: ProjectId,
    pub correlation_marker: String,
    pub draft: ExternalCreateIntentDraft,
    pub state: ExternalCreateIntentState,
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_issue_id: Option<IssueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_intent_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

impl ExternalCreateIntentRecord {
    /// Converts to the redacted Synapse wire summary.
    pub fn to_summary(&self) -> ExternalCreateIntentSummary {
        ExternalCreateIntentSummary {
            intent_id: self.intent_id,
            command_id: self.command_id,
            principal_id: self.principal_id.clone(),
            project_id: self.project_id,
            tracker_alias: self.tracker_alias.clone(),
            correlation_marker: self.correlation_marker.clone(),
            state: self.state,
            draft_title: self.draft.title.clone(),
            created_at: self.created_at.clone(),
            resolved_issue_id: self.resolved_issue_id,
            successor_intent_id: self.successor_intent_id,
            diagnostic: self.diagnostic.clone(),
        }
    }
}

/// Disposable conditional-fetch cursor/ETag checkpoint stored under `<cache_dir>/trackers/`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrackerCacheCheckpoint {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_synced_at: Option<String>,
}

impl TrackerCacheCheckpoint {
    fn path(cache_dir: &Path, project_id: ProjectId) -> PathBuf {
        cache_dir
            .join("trackers")
            .join(format!("{project_id}.json"))
    }

    fn scoped_path(cache_dir: &Path, project_id: ProjectId, binding_scope: &str) -> PathBuf {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(binding_scope.as_bytes());
        let hex = format!("{:x}", hasher.finalize());
        cache_dir
            .join("trackers")
            .join(format!("{project_id}-{}.json", &hex[..12]))
    }

    pub fn load_scoped(cache_dir: &Path, project_id: ProjectId, binding_scope: &str) -> Self {
        let p = Self::scoped_path(cache_dir, project_id, binding_scope);
        std::fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_scoped(
        &self,
        cache_dir: &Path,
        project_id: ProjectId,
        binding_scope: &str,
    ) -> std::io::Result<()> {
        let p = Self::scoped_path(cache_dir, project_id, binding_scope);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, data)?;
        std::fs::rename(tmp, p)
    }

    pub fn load(cache_dir: &Path, project_id: ProjectId) -> Self {
        let p = Self::path(cache_dir, project_id);
        std::fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, cache_dir: &Path, project_id: ProjectId) -> std::io::Result<()> {
        let p = Self::path(cache_dir, project_id);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, data)?;
        std::fs::rename(tmp, p)
    }
}

/// Converts a `synapse::tracker::TrackerPerm` set to wire representation.
pub fn perms_to_wire(perms: &BTreeSet<TrackerPerm>) -> Vec<TrackerPermWire> {
    perms
        .iter()
        .map(|p| match p {
            TrackerPerm::Read => TrackerPermWire::Read,
            TrackerPerm::Comment => TrackerPermWire::Comment,
            TrackerPerm::Write => TrackerPermWire::Write,
            TrackerPerm::Admin => TrackerPermWire::Admin,
        })
        .collect()
}

/// Evaluates `EffTrackerPerms(t) = actor ∩ delegators ∩ viewers ∩ workspace ∩ peer_ceiling ∩ credential_ceiling`.
///
/// Enforces `INV-TRACKER-OBO`:
/// - Missing or ungranted tracker alias yields the empty set (fail closed).
/// - `PeerTls` callers start from `peer_tracker_ceiling` (defaults to empty `{}`).
/// - Bots cannot receive `TrackerPerm::Admin` and require `EffectiveTier >= Act` for outbound mutations.
pub fn evaluate_effective_tracker_perms(
    policy: &CompiledPolicy,
    tracker_alias: &str,
    actor: &AuthPrincipal,
    delegators: &[AuthPrincipal],
    viewers: &[AuthPrincipal],
    peer_tracker_ceiling: Option<&BTreeMap<String, BTreeSet<TrackerPerm>>>,
) -> BTreeSet<TrackerPerm> {
    let mut eff = policy.raw_tracker_perms(actor, tracker_alias);
    if eff.is_empty() {
        return eff;
    }

    for d in delegators {
        let dp = policy.raw_tracker_perms(d, tracker_alias);
        eff.retain(|p| dp.contains(p));
        if eff.is_empty() {
            return eff;
        }
    }

    for v in viewers {
        let vp = policy.raw_tracker_perms(v, tracker_alias);
        eff.retain(|p| vp.contains(p));
        if eff.is_empty() {
            return eff;
        }
    }

    if let Some(ceiling_map) = peer_tracker_ceiling {
        let ceil = ceiling_map.get(tracker_alias).cloned().unwrap_or_default();
        eff.retain(|p| ceil.contains(p));
        // Peer ceilings are capped at Write (never Admin).
        eff.remove(&TrackerPerm::Admin);
    }

    if let Some(cred_ceil) = policy.tracker_credential_ceilings.get(tracker_alias) {
        eff.retain(|p| cred_ceil.contains(p));
    }

    if actor.kind == crate::config::PrincipalKind::Bot {
        eff.remove(&TrackerPerm::Admin);
    }

    eff
}

/// Checks whether a bot has sufficient `EffectiveTier >= Act` for outbound tracker mutations.
pub fn bot_tier_allows_tracker_write(tier: BotCapTier) -> bool {
    tier >= BotCapTier::Act
}

/// Converts wire `IntegrityTier` to `somad::authz::IntegrityTier`.
pub fn wire_to_authz_integrity(tier: WireIntegrityTier) -> IntegrityTier {
    match tier {
        WireIntegrityTier::T0Operator => IntegrityTier::T0Operator,
        WireIntegrityTier::T1VerifiedHuman => IntegrityTier::T1VerifiedHuman,
        WireIntegrityTier::T2Agent => IntegrityTier::T2Agent,
        WireIntegrityTier::T3ToolOrDoc => IntegrityTier::T3ToolOrDoc,
        WireIntegrityTier::T4UntrustedExternal => IntegrityTier::T4UntrustedExternal,
    }
}

/// Classifies an inbound external author against `[principals.<slug>.external]` by
/// **immutable `external_user_id` only** (never username/display name).
///
/// Unmapped authors, username squatters, or authors lacking `TrackerPerm::Write` are
/// stamped `WireIntegrityTier::T4UntrustedExternal` (`INV-TRACKER-UNTRUSTED-TAINT`).
pub fn classify_external_author(
    policy: &CompiledPolicy,
    tracker_alias: &str,
    author: Option<&ExternalAuthor>,
) -> WireIntegrityTier {
    let Some(author) = author else {
        return WireIntegrityTier::T4UntrustedExternal;
    };
    if author.is_bot {
        return WireIntegrityTier::T4UntrustedExternal;
    }
    let Some(principal) = policy
        .external_identities
        .get(&(tracker_alias.to_owned(), author.external_user_id.clone()))
    else {
        return WireIntegrityTier::T4UntrustedExternal;
    };
    let perms = evaluate_effective_tracker_perms(policy, tracker_alias, principal, &[], &[], None);
    if perms.contains(&TrackerPerm::Write) {
        WireIntegrityTier::T1VerifiedHuman
    } else {
        WireIntegrityTier::T4UntrustedExternal
    }
}

/// Classifies a normalized task's change set into an [`WireIntegrityTier`].
///
/// If the provider supplied only a snapshot (`changes.is_empty()`) or any change lacks an
/// attributed author (`author: None`), fails closed to `T4UntrustedExternal`.
pub fn classify_task_changes(
    policy: &CompiledPolicy,
    tracker_alias: &str,
    task: &NormalizedTask,
) -> WireIntegrityTier {
    if task.changes.is_empty() {
        return WireIntegrityTier::T4UntrustedExternal;
    }
    let mut worst = WireIntegrityTier::T1VerifiedHuman;
    for ch in &task.changes {
        let t = classify_change_event(policy, tracker_alias, ch);
        worst = worst.min(t);
    }
    worst
}

/// Classifies a single [`NormalizedChangeEvent`].
pub fn classify_change_event(
    policy: &CompiledPolicy,
    tracker_alias: &str,
    event: &NormalizedChangeEvent,
) -> WireIntegrityTier {
    classify_external_author(policy, tracker_alias, event.author.as_ref())
}

/// Folds an issue's `source_integrity` and all visible comments' `source_integrity`
/// (plus `restricted_source = true` on `CommentVisibility::Internal`) into a turn [`TaintLabel`].
pub fn fold_issue_taint(
    mut base: TaintLabel,
    issue: &IssueRecord,
    visible_comments: &[IssueComment],
) -> TaintLabel {
    let audience = base.conf_audience.clone();
    base.observe_input(
        &audience,
        wire_to_authz_integrity(issue.source_integrity),
        false,
        false,
    );
    for c in visible_comments {
        let restricted = c.visibility == CommentVisibility::Internal;
        base.observe_input(
            &audience,
            wire_to_authz_integrity(c.source_integrity),
            false,
            restricted,
        );
    }
    base
}

/// Returns `true` if a caller may read `CommentVisibility::Internal` comments on `tracker_alias`.
pub fn can_read_internal_comments(
    policy: &CompiledPolicy,
    tracker_alias: &str,
    eff_perms: &BTreeSet<TrackerPerm>,
    actor: &AuthPrincipal,
) -> bool {
    if eff_perms.contains(&TrackerPerm::Write) {
        return true;
    }
    if let Some(circles) = policy.tracker_private_notes_circles.get(tracker_alias) {
        return circles.iter().any(|circle| {
            policy
                .circles
                .get(circle)
                .is_some_and(|m| m.contains(actor))
        });
    }
    false
}

/// Per-project health & rate-limit state maintained in memory by [`TrackerCoordinator`].
#[derive(Debug, Clone)]
pub struct ProjectHealthState {
    pub health: TrackerHealth,
    pub retry_after_unix: Option<i64>,
}

pub type SyncOutcome = Result<TrackerHealth, (synapse::error::ErrorCode, String)>;

/// Single-flight coordinator for external tracker polling and mutation serialization.
#[derive(Default)]
pub struct TrackerCoordinator {
    providers: Mutex<BTreeMap<String, SharedTrackerProvider>>,
    sync_locks: Mutex<BTreeMap<ProjectId, Arc<Mutex<()>>>>,
    pub mutation_locks: Mutex<BTreeMap<IssueId, Arc<Mutex<()>>>>,
    health: Mutex<BTreeMap<ProjectId, ProjectHealthState>>,
    last_sync_outcomes: Mutex<BTreeMap<ProjectId, SyncOutcome>>,
    in_flight_commands: Arc<std::sync::Mutex<BTreeMap<String, String>>>,
}

/// RAII reservation holding an in-flight `(principal, command_id) -> request_digest` claim.
pub struct CommandReservationGuard {
    map: Arc<std::sync::Mutex<BTreeMap<String, String>>>,
    key: String,
}

impl Drop for CommandReservationGuard {
    fn drop(&mut self) {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&self.key);
    }
}

impl TrackerCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserves `(principal, command_id)` with `request_digest` before any provider I/O.
    ///
    /// Returns `CommandIdTaken` if a concurrent request already holds the same ID with a
    /// different digest, or `Unavailable` if an identical concurrent request is in flight.
    pub fn reserve_command(
        &self,
        principal: Uuid,
        command_id: synapse::ids::CommandId,
        request_digest: &str,
    ) -> Result<CommandReservationGuard, synapse::error::ErrorCode> {
        let key = crate::store::command_map_key(principal, command_id.as_uuid());
        let mut guard = self
            .in_flight_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing_digest) = guard.get(&key) {
            if existing_digest != request_digest {
                return Err(synapse::error::ErrorCode::CommandIdTaken);
            }
            return Err(synapse::error::ErrorCode::Unavailable);
        }
        guard.insert(key.clone(), request_digest.to_owned());
        Ok(CommandReservationGuard {
            map: Arc::clone(&self.in_flight_commands),
            key,
        })
    }

    /// Synchronously registers a provider during `SomadNode::open` (before accepting connections).
    pub fn register_provider_sync(&self, alias: String, provider: SharedTrackerProvider) {
        if let Ok(mut map) = self.providers.try_lock() {
            map.insert(alias, provider);
        }
    }

    /// Synchronously seeds `pending_outbox_count` from replayed WAL state during `SomadNode::open`.
    pub fn set_pending_outbox_count_sync(&self, project_id: ProjectId, pending_outbox_count: u32) {
        if pending_outbox_count == 0 {
            return;
        }
        if let Ok(mut map) = self.health.try_lock() {
            map.insert(
                project_id,
                ProjectHealthState {
                    health: TrackerHealth {
                        state: TrackerHealthState::Offline,
                        last_synced_at: None,
                        retry_after_at: None,
                        pending_outbox_count,
                        diagnostic: None,
                    },
                    retry_after_unix: None,
                },
            );
        }
    }

    pub async fn register_provider(&self, alias: String, provider: SharedTrackerProvider) {
        self.providers.lock().await.insert(alias, provider);
    }

    /// Atomically replaces all registered providers after a live policy reload.
    pub async fn replace_providers(&self, next: BTreeMap<String, SharedTrackerProvider>) {
        *self.providers.lock().await = next;
    }

    pub async fn provider(&self, alias: &str) -> Option<SharedTrackerProvider> {
        self.providers.lock().await.get(alias).cloned()
    }

    pub async fn sync_lock(&self, project_id: ProjectId) -> Arc<Mutex<()>> {
        let mut map = self.sync_locks.lock().await;
        map.entry(project_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn record_sync_outcome(&self, project_id: ProjectId, outcome: SyncOutcome) {
        self.last_sync_outcomes
            .lock()
            .await
            .insert(project_id, outcome);
    }

    pub async fn last_sync_outcome(&self, project_id: ProjectId) -> Option<SyncOutcome> {
        self.last_sync_outcomes
            .lock()
            .await
            .get(&project_id)
            .cloned()
    }

    pub async fn mutation_lock(&self, issue_id: IssueId) -> Arc<Mutex<()>> {
        let mut map = self.mutation_locks.lock().await;
        map.entry(issue_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn get_health(&self, project_id: ProjectId) -> TrackerHealth {
        self.health.lock().await.get(&project_id).map_or(
            TrackerHealth {
                state: TrackerHealthState::Online,
                last_synced_at: None,
                retry_after_at: None,
                pending_outbox_count: 0,
                diagnostic: None,
            },
            |h| h.health.clone(),
        )
    }

    pub async fn set_online(&self, project_id: ProjectId, synced_at: Timestamp) {
        self.set_online_with_outbox(project_id, synced_at, 0).await;
    }

    pub async fn set_online_with_outbox(
        &self,
        project_id: ProjectId,
        synced_at: Timestamp,
        pending_outbox_count: u32,
    ) {
        let mut map = self.health.lock().await;
        map.insert(
            project_id,
            ProjectHealthState {
                health: TrackerHealth {
                    state: TrackerHealthState::Online,
                    last_synced_at: Some(synced_at),
                    retry_after_at: None,
                    pending_outbox_count,
                    diagnostic: None,
                },
                retry_after_unix: None,
            },
        );
    }

    pub async fn set_offline_with_outbox(
        &self,
        project_id: ProjectId,
        pending_outbox_count: u32,
        diagnostic: String,
    ) {
        let mut map = self.health.lock().await;
        let last_synced_at = map
            .get(&project_id)
            .and_then(|h| h.health.last_synced_at.clone());
        map.insert(
            project_id,
            ProjectHealthState {
                health: TrackerHealth {
                    state: TrackerHealthState::Offline,
                    last_synced_at,
                    retry_after_at: None,
                    pending_outbox_count,
                    diagnostic: Some(diagnostic),
                },
                retry_after_unix: None,
            },
        );
    }

    pub async fn set_pending_outbox_count(&self, project_id: ProjectId, pending_outbox_count: u32) {
        let mut map = self.health.lock().await;
        if let Some(entry) = map.get_mut(&project_id) {
            entry.health.pending_outbox_count = pending_outbox_count;
        } else {
            map.insert(
                project_id,
                ProjectHealthState {
                    health: TrackerHealth {
                        state: TrackerHealthState::Offline,
                        last_synced_at: None,
                        retry_after_at: None,
                        pending_outbox_count,
                        diagnostic: None,
                    },
                    retry_after_unix: None,
                },
            );
        }
    }

    pub async fn set_rate_limited(
        &self,
        project_id: ProjectId,
        retry_after_ms: Option<u64>,
        diagnostic: String,
    ) -> TrackerHealth {
        let wait_secs = retry_after_ms.unwrap_or(60_000) / 1000;
        let now_unix = now_unix_secs();
        let retry_unix = now_unix.saturating_add(i64::try_from(wait_secs).unwrap_or(60));
        let retry_at = OffsetDateTime::from_unix_timestamp(retry_unix)
            .ok()
            .and_then(|dt| dt.format(&Rfc3339).ok())
            .and_then(|s| Timestamp::parse(&s).ok());
        let health = TrackerHealth {
            state: TrackerHealthState::RateLimited,
            last_synced_at: None,
            retry_after_at: retry_at,
            pending_outbox_count: 0,
            diagnostic: Some(crate::harness::redact_secrets(&diagnostic)),
        };
        let mut map = self.health.lock().await;
        map.insert(
            project_id,
            ProjectHealthState {
                health: health.clone(),
                retry_after_unix: Some(retry_unix),
            },
        );
        health
    }

    pub async fn active_rate_limit(&self, project_id: ProjectId) -> Option<TrackerHealth> {
        let now = now_unix_secs();
        let map = self.health.lock().await;
        if let Some(state) = map.get(&project_id)
            && state.health.state == TrackerHealthState::RateLimited
            && state.retry_after_unix.is_some_and(|until| now < until)
        {
            return Some(state.health.clone());
        }
        None
    }
}

/// Builds a [`SharedTrackerProvider`] from a validated [`crate::config::TrackerConfig`]
/// using the supplied [`crate::tracker_secrets::SecretBroker`].
pub fn build_provider_from_config(
    cfg: &crate::config::TrackerConfig,
    broker: &dyn crate::tracker_secrets::SecretBroker,
) -> Result<SharedTrackerProvider, String> {
    use soma_trackers::builtin::BuiltinProvider;
    use soma_trackers::github::{GitHubConfig, GitHubProvider};
    use soma_trackers::gitlab::{GitLabConfig, GitLabProvider};
    use soma_trackers::plugin::PluginTrackerStub;
    use soma_trackers::redmine::{RedmineConfig, RedmineProvider};
    use synapse::tracker::TrackerProviderKind;

    match cfg.kind {
        TrackerProviderKind::Soma => Ok(Arc::new(BuiltinProvider::new())),
        TrackerProviderKind::Plugin => {
            let cmd = cfg
                .plugin_command
                .clone()
                .ok_or_else(|| "plugin tracker requires plugin_command".to_owned())?;
            Ok(Arc::new(PluginTrackerStub::new(
                cmd,
                cfg.plugin_args.clone(),
            )))
        }
        TrackerProviderKind::Github => {
            let auth_ref = cfg
                .auth
                .as_ref()
                .ok_or_else(|| "github tracker requires auth SecretRef".to_owned())?;
            let token = broker.load(auth_ref).map_err(|e| e.to_string())?;
            let base_url = cfg.base_url.as_deref().unwrap_or("https://api.github.com");
            let owner = cfg
                .owner
                .as_deref()
                .ok_or_else(|| "github tracker requires owner".to_owned())?;
            let repo = cfg
                .repo
                .as_deref()
                .ok_or_else(|| "github tracker requires repo".to_owned())?;
            let mut gh_cfg = GitHubConfig::new(base_url, owner, repo);
            if let Some(prefix) = &cfg.status_prefix {
                gh_cfg.status_prefix.clone_from(prefix);
            }
            if let Some(ws_ref) = &cfg.webhook_secret {
                let ws = broker.load(ws_ref).map_err(|e| e.to_string())?;
                gh_cfg.webhook_secret = Some(ws);
            }
            let provider = GitHubProvider::new(gh_cfg, token.as_str().to_owned())
                .map_err(|e| e.to_string())?;
            Ok(Arc::new(provider))
        }
        TrackerProviderKind::Gitlab => {
            let auth_ref = cfg
                .auth
                .as_ref()
                .ok_or_else(|| "gitlab tracker requires auth SecretRef".to_owned())?;
            let token = broker.load(auth_ref).map_err(|e| e.to_string())?;
            let base_url = cfg.base_url.as_deref().unwrap_or("https://gitlab.com");
            let project_path = cfg
                .project_path
                .as_deref()
                .ok_or_else(|| "gitlab tracker requires project_path".to_owned())?;
            let mut gl_cfg = GitLabConfig::new(base_url, project_path);
            gl_cfg.scoped_labels = cfg.scoped_labels;
            if let Some(prefix) = &cfg.status_prefix {
                gl_cfg.status_prefix.clone_from(prefix);
            }
            if let Some(ws_ref) = &cfg.webhook_secret {
                let ws = broker.load(ws_ref).map_err(|e| e.to_string())?;
                gl_cfg.webhook_token = Some(ws);
            }
            let provider = GitLabProvider::new(gl_cfg, token.as_str().to_owned())
                .map_err(|e| e.to_string())?;
            Ok(Arc::new(provider))
        }
        TrackerProviderKind::Redmine => {
            let auth_ref = cfg
                .auth
                .as_ref()
                .ok_or_else(|| "redmine tracker requires auth SecretRef".to_owned())?;
            let api_key = broker.load(auth_ref).map_err(|e| e.to_string())?;
            let base_url = cfg
                .base_url
                .as_deref()
                .ok_or_else(|| "redmine tracker requires base_url".to_owned())?;
            let project_id = cfg
                .project_identifier
                .as_deref()
                .ok_or_else(|| "redmine tracker requires project_identifier".to_owned())?;
            let mut rm_cfg = RedmineConfig::new(base_url, project_id);
            rm_cfg.optimistic_lock = cfg.optimistic_lock;
            rm_cfg.status_id_map = cfg.status_id_map.clone();
            rm_cfg.closed_status_ids.clone_from(&cfg.closed_status_ids);
            if let Some(ws_ref) = &cfg.webhook_secret {
                let ws = broker.load(ws_ref).map_err(|e| e.to_string())?;
                rm_cfg.webhook_token = Some(ws);
            }
            let provider = RedmineProvider::new(rm_cfg, api_key.as_str().to_owned())
                .map_err(|e| e.to_string())?;
            Ok(Arc::new(provider))
        }
    }
}

/// Returns current UNIX epoch seconds.
pub fn now_unix_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs(),
    )
    .unwrap_or(0)
}
