//! Compiled authorization policy, OBO lattice, directional routing, approvals, tainting,
//! secret scanning, 4-rule promotion gate, Ed25519 `ScopeAssertion` minter, and audit ledger.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use synapse::error::ErrorCode;
use synapse::ids::{BotId, HostId, ProjectId, Timestamp, WorkspaceId};
use synapse::somad::HandoffDirection;
use synapse::visibility::{ConnectionRole, ContactVisibility, TransportTrust};
use uuid::Uuid;

use crate::config::{
    BotCapTier, ConfigError, DeploymentMode, OwnerRecord, PeerAction, PrincipalKind, SomadConfig,
    VaultPerm, validate_and_expand,
};
use crate::fs_util::{
    format_unix_secs, hex_decode, hex_encode, now_unix_secs, open_private_append,
    parse_rfc3339_unix_secs, read_json_optional, sha256_hex, write_json_atomic,
    write_private_atomic,
};

/// Maximum TTL (in seconds) allowed for signed `ScopeAssertion` envelopes.
pub const MAX_ASSERTION_TTL_SECS: i64 = 60;

/// Canonical cryptographic principal `(issuer, kind, id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AuthPrincipal {
    pub issuer: Uuid,
    pub kind: PrincipalKind,
    pub id: Uuid,
}

impl AuthPrincipal {
    pub fn local_human(host_id: Uuid, id: Uuid) -> Self {
        Self {
            issuer: host_id,
            kind: PrincipalKind::Human,
            id,
        }
    }

    pub fn local_bot(host_id: Uuid, id: Uuid) -> Self {
        Self {
            issuer: host_id,
            kind: PrincipalKind::Bot,
            id,
        }
    }
}

/// Classification tier for records and vaults (`public < internal < confidential < restricted`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Public = 0,
    #[default]
    Internal = 1,
    Confidential = 2,
    Restricted = 3,
}

/// Integrity tier for turn taint tracking (`T4_UntrustedExternal < ... < T0_Operator`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityTier {
    #[serde(rename = "t4_untrusted_external")]
    T4UntrustedExternal = 0,
    #[serde(rename = "t3_tool_or_doc")]
    T3ToolOrDoc = 1,
    #[serde(rename = "t2_agent")]
    T2Agent = 2,
    #[serde(rename = "t1_verified_human")]
    #[default]
    T1VerifiedHuman = 3,
    #[serde(rename = "t0_operator")]
    T0Operator = 4,
}

/// Vault write policy mirrored from `engram.toml` for promotion gate decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultWritePolicy {
    #[default]
    AutoWithinAudience,
    RequireApproval,
}

/// Monotonic turn taint label (`docs/architecture/authorization.md` §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintLabel {
    pub conf_audience: BTreeSet<Uuid>,
    pub integrity_tier: IntegrityTier,
    pub peer_tainted: bool,
    pub secret_candidate: bool,
    pub restricted_source: bool,
}

impl TaintLabel {
    pub fn new(channel_viewers: BTreeSet<Uuid>, integrity_tier: IntegrityTier) -> Self {
        Self {
            conf_audience: channel_viewers,
            integrity_tier,
            peer_tainted: false,
            secret_candidate: false,
            restricted_source: false,
        }
    }

    /// Monotonically narrows audience and joins integrity / sensitive tags.
    pub fn observe_input(
        &mut self,
        record_audience: &BTreeSet<Uuid>,
        input_integrity: IntegrityTier,
        peer_tainted: bool,
        restricted: bool,
    ) {
        self.conf_audience = self
            .conf_audience
            .intersection(record_audience)
            .copied()
            .collect();
        self.integrity_tier = self.integrity_tier.min(input_integrity);
        self.peer_tainted |= peer_tainted;
        self.restricted_source |= restricted;
    }
}

/// Inbound peer grant ceiling attached to cross-host turns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCeiling {
    pub enrollment_id: Uuid,
    pub grant_id: Uuid,
    pub grant_revision: u64,
    pub max_tier: BotCapTier,
    pub max_hops: u8,
    pub vault_ceiling: BTreeMap<String, BTreeSet<VaultPerm>>,
    #[serde(default)]
    pub tracker_ceiling: BTreeMap<String, BTreeSet<crate::config::TrackerPerm>>,
}

/// Authoritative, untruncated server-constructed `AuthContext` (`docs/architecture/authorization.md` §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthContext {
    pub actor: AuthPrincipal,
    pub delegators: Vec<AuthPrincipal>,
    pub channel_viewers: BTreeSet<AuthPrincipal>,
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default)]
    pub profile_id: Option<Uuid>,
    pub peer_ceiling: Option<PeerCeiling>,
    pub hops: u8,
    pub worker_depth: u8,
    pub workers_spawned: u16,
    pub active_handoff_ancestors: Vec<Uuid>,
    pub policy_generation: u64,
}

/// Compiled Profile isolation & layout-writer policy (`ADR-0012`).
#[derive(Debug, Clone)]
pub struct CompiledProfile {
    pub profile_id: Uuid,
    pub slug: String,
    pub allowed_hosts: Option<BTreeSet<Uuid>>,
    pub allowed_vaults: Option<BTreeSet<String>>,
    pub vault_ceiling: BTreeMap<String, BTreeSet<VaultPerm>>,
    pub layout_writers: BTreeSet<AuthPrincipal>,
}

/// Evaluated effective permissions for a single invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveScope {
    pub tier: BotCapTier,
    pub vault_perms: BTreeMap<String, BTreeSet<VaultPerm>>,
    pub ask_before_required: bool,
}

/// Compiled bot policy metadata.
#[derive(Debug, Clone)]
pub struct CompiledBot {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub contact: ContactVisibility,
    pub internal_senders: BTreeSet<Uuid>,
    pub tier_ceiling: BotCapTier,
    pub own_vaults: BTreeMap<String, BTreeSet<VaultPerm>>,
    pub upward: BTreeSet<String>,
    pub lateral: BTreeSet<String>,
    pub downward: BTreeSet<String>,
    pub cross_server: BTreeSet<String>,
    pub approvers: BTreeSet<AuthPrincipal>,
    pub ask_before: BTreeSet<String>,
    pub max_hops: Option<u8>,
}

/// Compiled inbound peer grant.
#[derive(Debug, Clone)]
pub struct CompiledInboundGrant {
    pub id: Uuid,
    pub allowed_callers: BTreeSet<AuthPrincipal>,
    pub target_bot_slugs: BTreeSet<String>,
    pub allowed_actions: BTreeSet<PeerAction>,
    pub max_tier: BotCapTier,
    pub max_hops: u8,
    pub vault_ceiling: BTreeMap<String, BTreeSet<VaultPerm>>,
    pub tracker_ceiling: BTreeMap<String, BTreeSet<crate::config::TrackerPerm>>,
    pub expires_at_unix: Option<i64>,
}

/// Compiled outbound peer grant.
#[derive(Debug, Clone)]
pub struct CompiledOutboundGrant {
    pub id: Uuid,
    pub allowed_initiators: BTreeSet<AuthPrincipal>,
    pub sending_bot_slugs: BTreeSet<String>,
    pub remote_target_ids: BTreeMap<Uuid, String>,
    pub allowed_actions: BTreeSet<PeerAction>,
    pub max_hops: u8,
    pub expires_at_unix: Option<i64>,
}

/// Compiled peer enrollment record.
#[derive(Debug, Clone)]
pub struct CompiledPeer {
    pub alias: String,
    pub host_id: Uuid,
    pub daemon_name: String,
    pub endpoint: String,
    pub tls_spki_sha256: String,
    pub ed25519_pubkey_sha256: String,
    pub enrollment_id: Uuid,
    pub grant_revision: u64,
    pub spt_secret: Option<String>,
    pub inbound_grants: Vec<CompiledInboundGrant>,
    pub outbound_grants: Vec<CompiledOutboundGrant>,
}

/// Immutable, lock-free compiled authorization policy snapshot.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub policy_generation: u64,
    pub host_id: Uuid,
    pub daemon_name: String,
    pub max_hops: u8,
    pub worker_max_depth: u8,
    pub workers_per_task: u16,
    pub mode: DeploymentMode,
    pub principals_by_slug: BTreeMap<String, AuthPrincipal>,
    pub humans_by_id: BTreeMap<Uuid, String>,
    pub circles: BTreeMap<String, BTreeSet<AuthPrincipal>>,
    pub bots_by_slug: BTreeMap<String, CompiledBot>,
    pub bots_by_id: BTreeMap<Uuid, String>,
    pub bot_grants: Vec<(BTreeSet<AuthPrincipal>, BTreeSet<String>, BotCapTier)>,
    pub vault_grants: Vec<(
        BTreeSet<AuthPrincipal>,
        BTreeSet<String>,
        BTreeSet<VaultPerm>,
    )>,
    pub peers_by_alias: BTreeMap<String, CompiledPeer>,
    pub peers_by_host_id: BTreeMap<Uuid, String>,
    pub principal_max_classification: BTreeMap<Uuid, Classification>,
    pub bot_max_classification: BTreeMap<String, Classification>,
    pub peers_by_enrollment: BTreeMap<Uuid, String>,
    pub read_only_vaults: BTreeSet<String>,
    pub vault_workspaces: BTreeMap<String, WorkspaceId>,
    pub workspace_viewers: BTreeMap<WorkspaceId, BTreeSet<AuthPrincipal>>,
    pub project_viewers: BTreeMap<ProjectId, BTreeSet<AuthPrincipal>>,
    pub project_lead_bots: BTreeMap<ProjectId, String>,
    /// Current declared non-internal squad leader per workspace (compiled from `cfg.squads`,
    /// never from stale WAL-retained squad records).
    pub workspace_squad_leaders: BTreeMap<WorkspaceId, Option<String>>,
    /// Compiled `[[grants.tracker]]` rules.
    pub tracker_grants: Vec<(
        BTreeSet<AuthPrincipal>,
        BTreeSet<String>,
        BTreeSet<crate::config::TrackerPerm>,
    )>,
    /// Per-tracker credential ceilings (`tracker_alias -> max perms`).
    pub tracker_credential_ceilings: BTreeMap<String, BTreeSet<crate::config::TrackerPerm>>,
    /// Per-tracker circles permitted to read `CommentVisibility::Internal` notes.
    pub tracker_private_notes_circles: BTreeMap<String, Vec<String>>,
    /// Immutable `(tracker_alias, external_user_id) -> AuthPrincipal` map (`INV-TRACKER-UNTRUSTED-TAINT`).
    pub external_identities: BTreeMap<(String, String), AuthPrincipal>,
    /// Project-to-tracker binding table.
    pub project_trackers: BTreeMap<ProjectId, crate::config::ProjectTrackerBindingConfig>,
    /// Raw tracker definitions (non-secret metadata + `SecretRef`s, never inline tokens).
    pub trackers: BTreeMap<String, crate::config::TrackerConfig>,
    pub profiles_by_id: BTreeMap<Uuid, CompiledProfile>,
    pub profile_ids_by_slug: BTreeMap<String, Uuid>,
}

impl CompiledPolicy {
    /// Compiles a raw `SomadConfig` (expanding `mode = "personal"` into explicit AST entries).
    #[allow(clippy::too_many_lines)]
    pub fn compile(
        raw: &SomadConfig,
        owner: Option<&OwnerRecord>,
        policy_generation: u64,
    ) -> Result<Self, ConfigError> {
        let cfg = validate_and_expand(raw, owner)?;
        let host_id = cfg.host.id;

        let mut principals_by_slug = BTreeMap::new();
        let mut principal_max_classification = BTreeMap::new();
        let mut humans_by_id = BTreeMap::new();
        for (slug, p) in &cfg.principals {
            if let Some(mc) = p.max_classification {
                principal_max_classification.insert(p.id, mc);
            }
            let principal = AuthPrincipal {
                issuer: host_id,
                kind: p.kind,
                id: p.id,
            };
            principals_by_slug.insert(slug.clone(), principal);
            if p.kind == PrincipalKind::Human {
                humans_by_id.insert(p.id, slug.clone());
            }
        }
        for (slug, b) in &cfg.bots {
            principals_by_slug.insert(slug.clone(), AuthPrincipal::local_bot(host_id, b.id));
        }

        // Build peer lookup maps first so remote principal pins resolve during Circle expansion.
        let mut peers_by_alias = BTreeMap::new();
        let mut peers_by_host_id = BTreeMap::new();
        let mut peers_by_enrollment = BTreeMap::new();
        for (alias, peer) in &cfg.peers {
            let mut inbound_grants = Vec::with_capacity(peer.inbound_grants.len());
            for g in &peer.inbound_grants {
                let allowed_callers = g
                    .allowed_callers
                    .iter()
                    .map(|c| AuthPrincipal {
                        issuer: peer.host_id,
                        kind: c.kind,
                        id: c.id,
                    })
                    .collect();
                let target_bot_slugs = g
                    .target_bots
                    .iter()
                    .filter_map(|t| t.strip_prefix("bot:").map(str::to_owned))
                    .collect();
                let vault_ceiling = g
                    .vault_ceiling
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            normalize_vault_perms_for_subject(
                                v.iter().copied().collect(),
                                false,
                                false,
                            ),
                        )
                    })
                    .collect();
                let tracker_ceiling = g
                    .tracker_ceiling
                    .iter()
                    .map(|(k, v)| {
                        let mut s: BTreeSet<crate::config::TrackerPerm> =
                            v.iter().copied().collect();
                        s.remove(&crate::config::TrackerPerm::Admin);
                        (k.clone(), s)
                    })
                    .collect();
                let expires_at_unix = g
                    .expires_at
                    .as_ref()
                    .and_then(|t| parse_rfc3339_unix_secs(t.as_str()).ok());
                inbound_grants.push(CompiledInboundGrant {
                    id: g.id,
                    allowed_callers,
                    target_bot_slugs,
                    allowed_actions: g.allowed_actions.iter().copied().collect(),
                    max_tier: g.max_tier,
                    max_hops: g.max_hops,
                    vault_ceiling,
                    tracker_ceiling,
                    expires_at_unix,
                });
            }
            let mut outbound_grants = Vec::with_capacity(peer.outbound_grants.len());
            for g in &peer.outbound_grants {
                let sending_bot_slugs = g
                    .sending_bots
                    .iter()
                    .filter_map(|s| s.strip_prefix("bot:").map(str::to_owned))
                    .collect();
                let remote_target_ids = g
                    .remote_targets
                    .iter()
                    .map(|t| (t.id, t.address.clone()))
                    .collect();
                let expires_at_unix = g
                    .expires_at
                    .as_ref()
                    .and_then(|t| parse_rfc3339_unix_secs(t.as_str()).ok());
                outbound_grants.push(CompiledOutboundGrant {
                    id: g.id,
                    allowed_initiators: BTreeSet::new(), // resolved after circles
                    sending_bot_slugs,
                    remote_target_ids,
                    allowed_actions: g.allowed_actions.iter().copied().collect(),
                    max_hops: g.max_hops,
                    expires_at_unix,
                });
            }
            peers_by_host_id.insert(peer.host_id, alias.clone());
            peers_by_enrollment.insert(peer.enrollment_id, alias.clone());
            peers_by_alias.insert(
                alias.clone(),
                CompiledPeer {
                    alias: alias.clone(),
                    host_id: peer.host_id,
                    daemon_name: peer.daemon_name.clone(),
                    endpoint: peer.endpoint.clone(),
                    tls_spki_sha256: peer.tls_spki_sha256.clone(),
                    ed25519_pubkey_sha256: peer.ed25519_pubkey_sha256.clone(),
                    enrollment_id: peer.enrollment_id,
                    grant_revision: peer.grant_revision,
                    spt_secret: peer.spt_secret.clone(),
                    inbound_grants,
                    outbound_grants,
                },
            );
        }

        // Expand circles transitively (DAG already verified acyclic and depth <= 8).
        let mut circles: BTreeMap<String, BTreeSet<AuthPrincipal>> = BTreeMap::new();
        for slug in cfg.circles.keys() {
            let expanded = expand_circle(slug, &cfg, &peers_by_alias, &mut BTreeMap::new());
            circles.insert(slug.clone(), expanded);
        }

        // Resolve outbound allowed_initiators now that circles are expanded.
        let mut resolved_initiators: Vec<(String, usize, BTreeSet<AuthPrincipal>)> = Vec::new();
        for (alias, peer_cfg) in &cfg.peers {
            for (idx, raw_g) in peer_cfg.outbound_grants.iter().enumerate() {
                let mut initiators = BTreeSet::new();
                for subj in &raw_g.allowed_initiators {
                    resolve_subject_principals(
                        subj,
                        &cfg,
                        &circles,
                        &peers_by_alias,
                        &mut initiators,
                    );
                }
                resolved_initiators.push((alias.clone(), idx, initiators));
            }
        }
        for (alias, idx, initiators) in resolved_initiators {
            if let Some(peer) = peers_by_alias.get_mut(&alias)
                && let Some(compiled) = peer.outbound_grants.get_mut(idx)
            {
                compiled.allowed_initiators = initiators;
            }
        }

        // Compile bots.
        let mut bots_by_slug = BTreeMap::new();
        let mut bot_max_classification = BTreeMap::new();
        let mut bots_by_id = BTreeMap::new();
        for (slug, b) in &cfg.bots {
            if let Some(mc) = b.max_classification {
                bot_max_classification.insert(slug.clone(), mc);
            }
            let mut own_vaults: BTreeMap<String, BTreeSet<VaultPerm>> = b
                .vaults
                .iter()
                .map(|(v, perms)| {
                    (
                        v.clone(),
                        normalize_vault_perms_for_subject(
                            perms.iter().copied().collect(),
                            false,
                            false,
                        ),
                    )
                })
                .collect();
            // Implicit private `agent_mind` vault grant for the bot itself.
            let mind_vault = format!("vault:mind-{}", b.id);
            own_vaults.entry(mind_vault).or_insert_with(|| {
                [VaultPerm::Read, VaultPerm::Prime, VaultPerm::Write]
                    .into_iter()
                    .collect()
            });

            let mut approvers = BTreeSet::new();
            for r in &b.policy.approvers {
                resolve_subject_principals(r, &cfg, &circles, &peers_by_alias, &mut approvers);
            }
            bots_by_id.insert(b.id, slug.clone());
            bots_by_slug.insert(
                slug.clone(),
                CompiledBot {
                    id: b.id,
                    slug: slug.clone(),
                    display_name: b.display_name.clone().unwrap_or_else(|| slug.clone()),
                    contact: b.contact,
                    internal_senders: b.internal_senders.iter().copied().collect(),
                    tier_ceiling: b.tier_ceiling,
                    own_vaults,
                    upward: b.policy.upward.iter().cloned().collect(),
                    lateral: b.policy.lateral.iter().cloned().collect(),
                    downward: b.policy.downward.iter().cloned().collect(),
                    cross_server: b.policy.cross_server.iter().cloned().collect(),
                    approvers,
                    ask_before: b.policy.ask_before.iter().cloned().collect(),
                    max_hops: b.policy.max_hops,
                },
            );
        }

        // Compile bot grants.
        let mut bot_grants = Vec::with_capacity(cfg.grants.bot.len());
        for g in &cfg.grants.bot {
            let mut subjects = BTreeSet::new();
            for s in &g.subjects {
                resolve_subject_principals(s, &cfg, &circles, &peers_by_alias, &mut subjects);
            }
            let mut targets = BTreeSet::new();
            for t in &g.targets {
                if let Some(slug) = t.strip_prefix("bot:") {
                    targets.insert(slug.to_owned());
                } else if let Some(circle_slug) = t.strip_prefix("circle:")
                    && let Some(members) = circles.get(circle_slug)
                {
                    for member in members {
                        if member.kind == PrincipalKind::Bot
                            && let Some(bot_slug) = bots_by_id.get(&member.id)
                        {
                            targets.insert(bot_slug.clone());
                        }
                    }
                }
            }
            bot_grants.push((subjects, targets, g.tier));
        }

        // Compile vault grants (normalized so `prime => read`).
        let mut vault_grants = Vec::with_capacity(cfg.grants.vault.len());
        for g in &cfg.grants.vault {
            let mut subjects = BTreeSet::new();
            for s in &g.subjects {
                resolve_subject_principals(s, &cfg, &circles, &peers_by_alias, &mut subjects);
            }
            let vaults: BTreeSet<String> = g.vaults.iter().cloned().collect();
            let perms: BTreeSet<VaultPerm> = g.perms.iter().copied().collect();
            vault_grants.push((subjects, vaults, perms));
        }

        // Compile workspace & project viewers and explicit lead bot bindings.
        let mut workspace_viewers: BTreeMap<WorkspaceId, BTreeSet<AuthPrincipal>> = BTreeMap::new();
        let mut ws_ids_by_slug: BTreeMap<String, WorkspaceId> = BTreeMap::new();
        for (slug, ws) in &cfg.workspaces {
            let ws_id = WorkspaceId::from_uuid(
                ws.id
                    .unwrap_or_else(|| Uuid::new_v5(&host_id, format!("ws:{slug}").as_bytes())),
            );
            ws_ids_by_slug.insert(slug.clone(), ws_id);
            if !ws.viewers.is_empty() {
                let mut viewers = BTreeSet::new();
                for v in &ws.viewers {
                    resolve_subject_principals(v, &cfg, &circles, &peers_by_alias, &mut viewers);
                }
                workspace_viewers.insert(ws_id, viewers);
            }
        }
        let mut project_viewers: BTreeMap<ProjectId, BTreeSet<AuthPrincipal>> = BTreeMap::new();
        let mut project_lead_bots: BTreeMap<ProjectId, String> = BTreeMap::new();
        for (slug, proj) in &cfg.projects {
            let proj_id = ProjectId::from_uuid(
                proj.id
                    .unwrap_or_else(|| Uuid::new_v5(&host_id, format!("proj:{slug}").as_bytes())),
            );
            if !proj.viewers.is_empty() {
                let mut viewers = BTreeSet::new();
                for v in &proj.viewers {
                    resolve_subject_principals(v, &cfg, &circles, &peers_by_alias, &mut viewers);
                }
                project_viewers.insert(proj_id, viewers);
            }
            if let Some(raw_lead) = proj.lead_bot.as_deref() {
                let bot_slug = raw_lead.strip_prefix("bot:").unwrap_or(raw_lead);
                project_lead_bots.insert(proj_id, bot_slug.to_owned());
            }
        }

        // Compile current declared non-internal squad leaders per workspace.
        let mut ws_leader_sets: BTreeMap<WorkspaceId, BTreeSet<String>> = BTreeMap::new();
        for squad in cfg.squads.values() {
            let ws_id = ws_ids_by_slug
                .get(&squad.workspace)
                .copied()
                .unwrap_or_else(|| {
                    WorkspaceId::from_uuid(Uuid::new_v5(
                        &host_id,
                        format!("ws:{}", squad.workspace).as_bytes(),
                    ))
                });
            if let Some(raw_leader) = squad.leader.as_deref() {
                let bot_slug = raw_leader.strip_prefix("bot:").unwrap_or(raw_leader);
                if bots_by_slug
                    .get(bot_slug)
                    .is_some_and(|b| b.contact != ContactVisibility::Internal)
                {
                    ws_leader_sets
                        .entry(ws_id)
                        .or_default()
                        .insert(bot_slug.to_owned());
                }
            }
        }
        let workspace_squad_leaders: BTreeMap<WorkspaceId, Option<String>> = ws_leader_sets
            .into_iter()
            .map(|(ws_id, leaders)| {
                let unique = if leaders.len() == 1 {
                    leaders.into_iter().next()
                } else {
                    None
                };
                (ws_id, unique)
            })
            .collect();

        let mut tracker_grants = Vec::new();
        for g in &cfg.grants.tracker {
            let mut subjects = BTreeSet::new();
            for s in &g.subjects {
                resolve_subject_principals(s, &cfg, &circles, &peers_by_alias, &mut subjects);
            }
            let trackers: BTreeSet<String> = g.trackers.iter().cloned().collect();
            let perms: BTreeSet<crate::config::TrackerPerm> = g.perms.iter().copied().collect();
            tracker_grants.push((subjects, trackers, perms));
        }
        // Bot-local `[bots.<slug>].trackers` grants (never Admin).
        for (slug, bot) in &cfg.bots {
            let bot_principal = AuthPrincipal::local_bot(host_id, bot.id);
            let _ = slug;
            for (tracker_alias, perms) in &bot.trackers {
                let mut set: BTreeSet<crate::config::TrackerPerm> = perms.iter().copied().collect();
                set.remove(&crate::config::TrackerPerm::Admin);
                if !set.is_empty() {
                    tracker_grants.push((
                        BTreeSet::from([bot_principal]),
                        BTreeSet::from([tracker_alias.clone()]),
                        set,
                    ));
                }
            }
        }
        // Personal mode: grant owner full tracker permissions on all configured trackers.
        if cfg.mode == DeploymentMode::Personal
            && let Some(owner_rec) = owner
        {
            let owner_principal = AuthPrincipal::local_human(host_id, owner_rec.owner_id);
            let all_trackers: BTreeSet<String> = cfg.trackers.keys().cloned().collect();
            if !all_trackers.is_empty() {
                tracker_grants.push((
                    BTreeSet::from([owner_principal]),
                    all_trackers,
                    BTreeSet::from([
                        crate::config::TrackerPerm::Read,
                        crate::config::TrackerPerm::Comment,
                        crate::config::TrackerPerm::Write,
                        crate::config::TrackerPerm::Admin,
                    ]),
                ));
            }
        }

        let mut tracker_credential_ceilings = BTreeMap::new();
        let mut tracker_private_notes_circles = BTreeMap::new();
        for (alias, tc) in &cfg.trackers {
            if !tc.credential_ceiling.is_empty() {
                tracker_credential_ceilings.insert(
                    alias.clone(),
                    tc.credential_ceiling.iter().copied().collect(),
                );
            }
            if !tc.private_notes_circles.is_empty() {
                tracker_private_notes_circles
                    .insert(alias.clone(), tc.private_notes_circles.clone());
            }
        }

        let mut external_identities = BTreeMap::new();
        for (slug, p) in &cfg.principals {
            if let Some(principal) = principals_by_slug.get(slug) {
                for (tracker_alias, ext_id) in &p.external {
                    external_identities.insert((tracker_alias.clone(), ext_id.clone()), *principal);
                }
            }
        }

        let mut project_trackers = BTreeMap::new();
        for (slug, proj) in &cfg.projects {
            let proj_id = ProjectId::from_uuid(
                proj.id
                    .unwrap_or_else(|| Uuid::new_v5(&host_id, format!("proj:{slug}").as_bytes())),
            );
            if let Some(binding) = &proj.tracker {
                project_trackers.insert(proj_id, binding.clone());
            }
        }

        let mut profiles_by_id = BTreeMap::new();
        let mut profile_ids_by_slug = BTreeMap::new();
        for (slug, prof) in &cfg.profiles {
            let pid = prof
                .id
                .unwrap_or_else(|| crate::config::derive_profile_id(host_id, slug));
            let allowed_hosts = prof
                .allowed_hosts
                .as_ref()
                .map(|v| v.iter().copied().collect::<BTreeSet<_>>());
            let allowed_vaults = prof
                .allowed_vaults
                .as_ref()
                .map(|v| v.iter().cloned().collect::<BTreeSet<_>>());
            let mut vault_ceiling = BTreeMap::new();
            for (vref, perms) in &prof.vault_ceiling {
                let raw: BTreeSet<VaultPerm> = perms.iter().copied().collect();
                vault_ceiling.insert(vref.clone(), normalize_vault_perms(raw, false));
            }
            let mut layout_writers = BTreeSet::new();
            if let Some(owners) = circles.get("owner") {
                layout_writers.extend(owners.iter().copied());
            }
            for raw_writer in &prof.layout_writers {
                resolve_subject_principals(
                    raw_writer,
                    &cfg,
                    &circles,
                    &peers_by_alias,
                    &mut layout_writers,
                );
            }
            profile_ids_by_slug.insert(slug.clone(), pid);
            profiles_by_id.insert(
                pid,
                CompiledProfile {
                    profile_id: pid,
                    slug: slug.clone(),
                    allowed_hosts,
                    allowed_vaults,
                    vault_ceiling,
                    layout_writers,
                },
            );
        }
        if profiles_by_id.is_empty() {
            let pid = crate::config::default_profile_id(host_id);
            let mut layout_writers = BTreeSet::new();
            if let Some(owners) = circles.get("owner") {
                layout_writers.extend(owners.iter().copied());
            }
            profile_ids_by_slug.insert("default".to_owned(), pid);
            profiles_by_id.insert(
                pid,
                CompiledProfile {
                    profile_id: pid,
                    slug: "default".to_owned(),
                    allowed_hosts: None,
                    allowed_vaults: None,
                    vault_ceiling: BTreeMap::new(),
                    layout_writers,
                },
            );
        }

        Ok(Self {
            policy_generation,
            host_id,
            daemon_name: cfg.host.name,
            max_hops: cfg.defaults.max_hops,
            worker_max_depth: cfg.defaults.worker_max_depth,
            workers_per_task: cfg.defaults.workers_per_task,
            mode: cfg.mode,
            principals_by_slug,
            humans_by_id,
            circles,
            bots_by_slug,
            bots_by_id,
            bot_grants,
            vault_grants,
            peers_by_alias,
            peers_by_host_id,
            principal_max_classification,
            bot_max_classification,
            peers_by_enrollment,
            read_only_vaults: BTreeSet::new(),
            vault_workspaces: BTreeMap::new(),
            workspace_viewers,
            project_viewers,
            project_lead_bots,
            workspace_squad_leaders,
            tracker_grants,
            tracker_credential_ceilings,
            tracker_private_notes_circles,
            external_identities,
            project_trackers,
            trackers: cfg.trackers,
            profiles_by_id,
            profile_ids_by_slug,
        })
    }

    /// Returns the union of raw tracker permissions granted directly to `principal` for `tracker_alias`.
    pub fn raw_tracker_perms(
        &self,
        principal: &AuthPrincipal,
        tracker_alias: &str,
    ) -> BTreeSet<crate::config::TrackerPerm> {
        let mut out = BTreeSet::new();
        for (subjects, trackers, perms) in &self.tracker_grants {
            if subjects.contains(principal)
                && (trackers.contains(tracker_alias) || trackers.contains("*"))
            {
                out.extend(perms.iter().copied());
            }
        }
        out
    }

    /// Returns `true` when `profile_id` allows accessing `host_id` (fail closed if profile unknown).
    pub fn profile_allows_host(&self, profile_id: Option<Uuid>, host_id: Uuid) -> bool {
        let Some(pid) = profile_id else {
            return true;
        };
        let Some(prof) = self.profiles_by_id.get(&pid) else {
            return false;
        };
        match &prof.allowed_hosts {
            Some(hosts) => hosts.contains(&host_id),
            None => true,
        }
    }

    /// Returns `true` when `principal` holds `profile_layout:write` on `profile_id`
    /// (always true for `circle:owner` members).
    pub fn can_write_profile_layout(&self, principal: &AuthPrincipal, profile_id: Uuid) -> bool {
        if self
            .circles
            .get("owner")
            .is_some_and(|owners| owners.contains(principal))
        {
            return true;
        }
        self.profiles_by_id
            .get(&profile_id)
            .is_some_and(|p| p.layout_writers.contains(principal))
    }

    /// Computes the profile-level Vault gate for `profile_id` and `vault`.
    fn profile_vault_gate(
        &self,
        profile_id: Option<Uuid>,
        vault: &str,
    ) -> synapse::security_kernel::ProfileVaultGate {
        let Some(pid) = profile_id else {
            return synapse::security_kernel::ProfileVaultGate::Unrestricted;
        };
        let Some(prof) = self.profiles_by_id.get(&pid) else {
            return synapse::security_kernel::ProfileVaultGate::Denied;
        };
        if let Some(ref allowed) = prof.allowed_vaults
            && !allowed.contains(vault)
        {
            return synapse::security_kernel::ProfileVaultGate::Denied;
        }
        if !prof.vault_ceiling.is_empty() {
            let Some(ceil) = prof.vault_ceiling.get(vault) else {
                return synapse::security_kernel::ProfileVaultGate::Denied;
            };
            return synapse::security_kernel::ProfileVaultGate::Clamped(vault_perm_set_from_somad(
                ceil,
            ));
        }
        synapse::security_kernel::ProfileVaultGate::Unrestricted
    }

    /// Monotonically narrows `perms` by `ProfileVaultCeiling(P, vault)`.
    /// Unknown `profile_id` or omitted vault (when `allowed_vaults` or `vault_ceiling` is declared)
    /// evaluates to `∅` (fail closed).
    pub fn narrow_with_profile_ceiling(
        &self,
        profile_id: Option<Uuid>,
        vault: &str,
        perms: BTreeSet<VaultPerm>,
    ) -> BTreeSet<VaultPerm> {
        match self.profile_vault_gate(profile_id, vault) {
            synapse::security_kernel::ProfileVaultGate::Unrestricted => perms,
            synapse::security_kernel::ProfileVaultGate::Denied => BTreeSet::new(),
            synapse::security_kernel::ProfileVaultGate::Clamped(ceil) => {
                somad_from_vault_perm_set(vault_perm_set_from_somad(&perms).intersect(ceil))
            }
        }
    }

    /// Looks up the maximum granted bot tier for `principal` targeting `bot_slug`.
    pub fn grant_tier(&self, principal: &AuthPrincipal, bot_slug: &str) -> BotCapTier {
        let mut best = BotCapTier::None;
        for (subjects, targets, tier) in &self.bot_grants {
            if subjects.contains(principal) && targets.contains(bot_slug) {
                best = best.max(*tier);
            }
        }
        best
    }

    /// Looks up the union of vault permissions granted to `principal` for `vault`.
    pub fn grant_vault_perms(&self, principal: &AuthPrincipal, vault: &str) -> BTreeSet<VaultPerm> {
        let mut out = BTreeSet::new();
        // If principal is a local bot, include its own declared vault map.
        if principal.issuer == self.host_id
            && principal.kind == PrincipalKind::Bot
            && let Some(slug) = self.bots_by_id.get(&principal.id)
            && let Some(bot) = self.bots_by_slug.get(slug)
            && let Some(perms) = bot.own_vaults.get(vault)
        {
            out.extend(perms.iter().copied());
        }
        for (subjects, vaults, perms) in &self.vault_grants {
            if subjects.contains(principal) && vaults.contains(vault) {
                out.extend(perms.iter().copied());
            }
        }
        normalize_vault_perms_for_subject(
            out,
            self.read_only_vaults.contains(vault),
            principal.kind == PrincipalKind::Human,
        )
    }

    /// Looks up a local bot by UUID.
    pub fn bot_by_id(&self, id: BotId) -> Option<&CompiledBot> {
        self.bots_by_id
            .get(&id.as_uuid())
            .and_then(|slug| self.bots_by_slug.get(slug))
    }

    /// Looks up a local bot by slug.
    pub fn bot_by_slug(&self, slug: &str) -> Option<&CompiledBot> {
        self.bots_by_slug.get(slug)
    }

    /// Returns a human principal by slug.
    pub fn human_principal(&self, slug: &str) -> Option<AuthPrincipal> {
        self.principals_by_slug
            .get(slug)
            .copied()
            .filter(|p| p.kind == PrincipalKind::Human)
    }

    /// Returns true if every principal in `{actor} ∪ delegators` is allowed to view `workspace_id`.
    /// Empty `viewers` preserves default local visibility.
    pub fn can_view_workspace(
        &self,
        workspace_id: WorkspaceId,
        actor: &AuthPrincipal,
        delegators: &[AuthPrincipal],
    ) -> bool {
        let Some(viewers) = self.workspace_viewers.get(&workspace_id) else {
            return true;
        };
        if viewers.is_empty() {
            return true;
        }
        viewers.contains(actor) && delegators.iter().all(|d| viewers.contains(d))
    }

    /// Returns true if every principal in `{actor} ∪ delegators` is allowed to view `project_id`
    /// within `workspace_id`. Empty `viewers` preserves default local visibility.
    pub fn can_view_project(
        &self,
        workspace_id: WorkspaceId,
        project_id: ProjectId,
        actor: &AuthPrincipal,
        delegators: &[AuthPrincipal],
    ) -> bool {
        if !self.can_view_workspace(workspace_id, actor, delegators) {
            return false;
        }
        let Some(viewers) = self.project_viewers.get(&project_id) else {
            return true;
        };
        if viewers.is_empty() {
            return true;
        }
        viewers.contains(actor) && delegators.iter().all(|d| viewers.contains(d))
    }

    /// Resolves a project's non-internal lead bot without guessing:
    /// 1. Explicit `project.lead_bot`
    /// 2. Unique workspace squad leader (non-internal)
    /// 3. Sole non-internal bot declared on the host
    /// 4. Otherwise `None`
    pub fn resolve_project_lead_bot(
        &self,
        project_id: ProjectId,
        workspace_id: WorkspaceId,
        _squads: &BTreeMap<synapse::ids::SquadId, synapse::somad::SquadRecord>,
    ) -> Option<&CompiledBot> {
        if let Some(slug) = self.project_lead_bots.get(&project_id) {
            return self
                .bots_by_slug
                .get(slug)
                .filter(|b| b.contact != ContactVisibility::Internal);
        }

        if let Some(Some(slug)) = self.workspace_squad_leaders.get(&workspace_id) {
            return self
                .bots_by_slug
                .get(slug)
                .filter(|b| b.contact != ContactVisibility::Internal);
        }

        let non_internal: Vec<&CompiledBot> = self
            .bots_by_slug
            .values()
            .filter(|b| b.contact != ContactVisibility::Internal)
            .collect();
        if non_internal.len() == 1 {
            return Some(non_internal[0]);
        }

        None
    }

    /// Authorizes a private project chat binding for `actor` (with optional `delegators`).
    /// Enforces `role ∈ {Operator, Agent}`, workspace/project `viewers`, non-internal lead bot
    /// resolution, and `evaluate_effective_scope >= BotCapTier::Chat` under `actor ∩ delegators`.
    pub fn authorize_project_chat(
        &self,
        role: &ConnectionRole,
        actor: &AuthPrincipal,
        delegators: &[AuthPrincipal],
        project_id: ProjectId,
        workspace_id: WorkspaceId,
        squads: &BTreeMap<synapse::ids::SquadId, synapse::somad::SquadRecord>,
    ) -> Option<&CompiledBot> {
        if !matches!(role, ConnectionRole::Operator | ConnectionRole::Agent) {
            return None;
        }
        if !self.can_view_project(workspace_id, project_id, actor, delegators) {
            return None;
        }
        let lead = self.resolve_project_lead_bot(project_id, workspace_id, squads)?;
        let mut channel_viewers = BTreeSet::new();
        channel_viewers.insert(*actor);
        for d in delegators {
            channel_viewers.insert(*d);
        }
        let auth_ctx = AuthContext {
            actor: *actor,
            delegators: delegators.to_vec(),
            channel_viewers,
            workspace_id: Some(workspace_id),
            profile_id: None,
            peer_ceiling: None,
            hops: 0,
            worker_depth: 0,
            workers_spawned: 0,
            active_handoff_ancestors: Vec::new(),
            policy_generation: self.policy_generation,
        };
        let eff = evaluate_effective_scope(self, &auth_ctx, &lead.slug, &[], None);
        if eff.tier >= BotCapTier::Chat {
            Some(lead)
        } else {
            None
        }
    }

    /// Deterministic per-`(host_id, project_id, viewer_principal_uuid, lead_bot_id)` IDs
    /// for a private project chat session and thread.
    pub fn project_chat_ids(
        &self,
        project_id: ProjectId,
        viewer_principal_uuid: Uuid,
        lead_bot_id: BotId,
    ) -> (synapse::ids::SessionId, synapse::ids::ThreadId) {
        let session_id = synapse::ids::SessionId::from_uuid(Uuid::new_v5(
            &self.host_id,
            format!("project-session:{project_id}:{viewer_principal_uuid}:{lead_bot_id}")
                .as_bytes(),
        ));
        let thread_id = synapse::ids::ThreadId::from_uuid(Uuid::new_v5(
            &self.host_id,
            format!("project-thread:{project_id}:{viewer_principal_uuid}:{lead_bot_id}").as_bytes(),
        ));
        (session_id, thread_id)
    }

    /// Resolves whether a caller may list or resolve a bot contact (`INV-AUTH-08`).
    pub fn visible_bot_for_resolve(
        &self,
        query: &str,
        role: &ConnectionRole,
    ) -> Option<&CompiledBot> {
        let slug = query
            .strip_prefix("bot:")
            .or_else(|| {
                query
                    .split_once('@')
                    .and_then(|(s, d)| (d == self.daemon_name).then_some(s))
            })
            .unwrap_or(query);
        let bot = self.bots_by_slug.get(slug)?;
        match synapse::visibility::can_resolve_contact(bot.contact, true, role) {
            synapse::visibility::ContactResolveOutcome::Allowed => Some(bot),
            synapse::visibility::ContactResolveOutcome::NotFound => None,
        }
    }
}

fn expand_circle(
    slug: &str,
    cfg: &SomadConfig,
    peers_by_alias: &BTreeMap<String, CompiledPeer>,
    memo: &mut BTreeMap<String, BTreeSet<AuthPrincipal>>,
) -> BTreeSet<AuthPrincipal> {
    if let Some(existing) = memo.get(slug) {
        return existing.clone();
    }
    let mut out = BTreeSet::new();
    if let Some(circle) = cfg.circles.get(slug) {
        for member in &circle.members {
            resolve_subject_principals(member, cfg, memo, peers_by_alias, &mut out);
        }
        for inc in &circle.includes {
            if let Some(child) = inc.strip_prefix("circle:") {
                let child_set = expand_circle(child, cfg, peers_by_alias, memo);
                out.extend(child_set);
            }
        }
    }
    memo.insert(slug.to_owned(), out.clone());
    out
}

fn resolve_subject_principals(
    raw: &str,
    cfg: &SomadConfig,
    circles: &BTreeMap<String, BTreeSet<AuthPrincipal>>,
    peers_by_alias: &BTreeMap<String, CompiledPeer>,
    out: &mut BTreeSet<AuthPrincipal>,
) {
    if let Some(circle_slug) = raw.strip_prefix("circle:") {
        if let Some(members) = circles.get(circle_slug) {
            out.extend(members.iter().copied());
        }
        return;
    }
    if let Some(rest) = raw.strip_prefix("human:") {
        if let Some((uuid_str, peer_alias)) = rest.split_once('@') {
            if let (Ok(id), Some(peer)) =
                (Uuid::parse_str(uuid_str), peers_by_alias.get(peer_alias))
            {
                out.insert(AuthPrincipal {
                    issuer: peer.host_id,
                    kind: PrincipalKind::Human,
                    id,
                });
            }
        } else if let Some(p) = cfg.principals.get(rest) {
            out.insert(AuthPrincipal {
                issuer: cfg.host.id,
                kind: p.kind,
                id: p.id,
            });
        }
        return;
    }
    if let Some(rest) = raw.strip_prefix("bot:") {
        if let Some((uuid_str, peer_alias)) = rest.split_once('@') {
            if let (Ok(id), Some(peer)) =
                (Uuid::parse_str(uuid_str), peers_by_alias.get(peer_alias))
            {
                out.insert(AuthPrincipal {
                    issuer: peer.host_id,
                    kind: PrincipalKind::Bot,
                    id,
                });
            }
        } else if let Some(b) = cfg.bots.get(rest) {
            out.insert(AuthPrincipal::local_bot(cfg.host.id, b.id));
        } else if let Some(p) = cfg.principals.get(rest) {
            out.insert(AuthPrincipal {
                issuer: cfg.host.id,
                kind: p.kind,
                id: p.id,
            });
        }
    }
}

fn vault_perm_set_from_somad(
    perms: &BTreeSet<VaultPerm>,
) -> synapse::security_kernel::VaultPermSet {
    use synapse::security_kernel::VaultPermSet;
    let mut bits = 0u8;
    for perm in perms {
        bits |= match perm {
            VaultPerm::Read => VaultPermSet::READ.0,
            VaultPerm::Prime => VaultPermSet::PRIME.0,
            VaultPerm::Write => VaultPermSet::WRITE.0,
            VaultPerm::Admin => VaultPermSet::ADMIN.0,
        };
    }
    VaultPermSet(bits)
}

fn somad_from_vault_perm_set(set: synapse::security_kernel::VaultPermSet) -> BTreeSet<VaultPerm> {
    use synapse::security_kernel::VaultPermSet;
    let mut out = BTreeSet::new();
    if set.contains(VaultPermSet::READ) {
        out.insert(VaultPerm::Read);
    }
    if set.contains(VaultPermSet::PRIME) {
        out.insert(VaultPerm::Prime);
    }
    if set.contains(VaultPermSet::WRITE) {
        out.insert(VaultPerm::Write);
    }
    if set.contains(VaultPermSet::ADMIN) {
        out.insert(VaultPerm::Admin);
    }
    out
}

fn tier_from_u8(raw: u8) -> BotCapTier {
    match raw {
        1 => BotCapTier::Observe,
        2 => BotCapTier::Chat,
        3 => BotCapTier::Act,
        4 => BotCapTier::Approve,
        _ => BotCapTier::None,
    }
}

/// Normalizes a vault permission set using the shared `synapse::security_kernel` rules.
#[allow(clippy::needless_pass_by_value)]
pub fn normalize_vault_perms_for_subject(
    perms: BTreeSet<VaultPerm>,
    read_only: bool,
    allow_admin: bool,
) -> BTreeSet<VaultPerm> {
    somad_from_vault_perm_set(vault_perm_set_from_somad(&perms).normalize(read_only, allow_admin))
}

/// Normalizes a vault permission set (`prime => read`, `admin` implies all, `read_only` clamps).
pub fn normalize_vault_perms(perms: BTreeSet<VaultPerm>, read_only: bool) -> BTreeSet<VaultPerm> {
    normalize_vault_perms_for_subject(perms, read_only, true)
}

/// Evaluates the monotonic OBO effective scope lattice (`INV-AUTH-01`).
///
/// Computes effective Vault permissions directly for stateless gateway calls (`Human` or `Bot`)
/// without requiring a target bot slug to exist in `policy.bots_by_slug`.
///
/// Intersects `actor ∩ delegators ∩ channel_viewers ∩ WsCeiling ∩ PeerCeiling` and includes
/// `bot.own_vaults` when the caller is a scoped `Bot`.
pub fn evaluate_gateway_vault_scope(
    policy: &CompiledPolicy,
    ctx: &AuthContext,
) -> BTreeMap<String, BTreeSet<VaultPerm>> {
    if ctx.channel_viewers.is_empty() {
        return BTreeMap::new();
    }
    let mut candidate_vaults: Vec<String> = policy
        .vault_grants
        .iter()
        .flat_map(|(_, vs, _)| vs.iter().cloned())
        .collect();
    for bot in policy.bots_by_slug.values() {
        for v in bot.own_vaults.keys() {
            candidate_vaults.push(v.clone());
        }
    }
    candidate_vaults.sort();
    candidate_vaults.dedup();

    let allow_admin = ctx.actor.kind == PrincipalKind::Human && ctx.peer_ceiling.is_none();
    let mut out = BTreeMap::new();
    for vault in candidate_vaults {
        let ws_ok = policy
            .vault_workspaces
            .get(&vault)
            .is_none_or(|required_ws| ctx.workspace_id == Some(*required_ws));
        let actor_perms = vault_perm_set_from_somad(&policy.grant_vault_perms(&ctx.actor, &vault));
        let delegator_perms: Vec<_> = ctx
            .delegators
            .iter()
            .map(|d| vault_perm_set_from_somad(&policy.grant_vault_perms(d, &vault)))
            .collect();
        let viewer_perms: Vec<_> = ctx
            .channel_viewers
            .iter()
            .map(|v| vault_perm_set_from_somad(&policy.grant_vault_perms(v, &vault)))
            .collect();
        let peer_ceil = ctx.peer_ceiling.as_ref().map(|c| {
            c.vault_ceiling.get(&vault).map_or(
                synapse::security_kernel::VaultPermSet::EMPTY,
                vault_perm_set_from_somad,
            )
        });
        let eff = synapse::security_kernel::evaluate_vault_obo_kernel(
            actor_perms,
            None,
            &delegator_perms,
            &viewer_perms,
            ws_ok,
            peer_ceil,
            policy.profile_vault_gate(ctx.profile_id, &vault),
            policy.read_only_vaults.contains(&vault),
            allow_admin,
        );
        if !eff.is_empty() {
            out.insert(vault, somad_from_vault_perm_set(eff));
        }
    }
    out
}

/// Computes:
/// - `EffectiveTier(A, D, V, target) = min(A.tier_ceiling, min_{d in D} GrantTier(d, target), min_{u in V} GrantTier(u, target), PeerMaxTier)`
/// - `EffVaultPerms(v) = Norm(Grants(A)[v] ∩ ⋂_{d in D} Grants(d)[v] ∩ ⋂_{u in V} Grants(u)[v] ∩ WsCeiling ∩ PeerCeiling)`
pub fn evaluate_effective_scope(
    policy: &CompiledPolicy,
    ctx: &AuthContext,
    target_bot_slug: &str,
    candidate_vaults: &[String],
    requested_action: Option<&str>,
) -> EffectiveScope {
    let Some(target) = policy.bots_by_slug.get(target_bot_slug) else {
        return EffectiveScope {
            tier: BotCapTier::None,
            vault_perms: BTreeMap::new(),
            ask_before_required: false,
        };
    };

    // Empty/unknown channel viewers fail closed to `none`.
    if ctx.channel_viewers.is_empty() {
        return EffectiveScope {
            tier: BotCapTier::None,
            vault_perms: BTreeMap::new(),
            ask_before_required: false,
        };
    }

    let target_principal = AuthPrincipal::local_bot(policy.host_id, target.id);
    let actor_distinct = ctx.actor != target_principal;
    let actor_grant_if_distinct =
        actor_distinct.then(|| policy.grant_tier(&ctx.actor, target_bot_slug) as u8);
    let delegator_grants: Vec<u8> = ctx
        .delegators
        .iter()
        .map(|d| policy.grant_tier(d, target_bot_slug) as u8)
        .collect();
    let viewer_grants: Vec<u8> = ctx
        .channel_viewers
        .iter()
        .map(|v| policy.grant_tier(v, target_bot_slug) as u8)
        .collect();
    let peer_max_tier = ctx.peer_ceiling.as_ref().map(|c| c.max_tier as u8);
    let tier = tier_from_u8(synapse::security_kernel::evaluate_tier_obo_kernel(
        target.tier_ceiling as u8,
        actor_grant_if_distinct,
        &delegator_grants,
        &viewer_grants,
        peer_max_tier,
    ));

    let allow_admin = ctx.actor.kind == PrincipalKind::Human && ctx.peer_ceiling.is_none();
    let mut vault_perms = BTreeMap::new();
    for vault in candidate_vaults {
        let ws_ok = policy
            .vault_workspaces
            .get(vault)
            .is_none_or(|required_ws| ctx.workspace_id == Some(*required_ws));
        let actor_perms = vault_perm_set_from_somad(&policy.grant_vault_perms(&ctx.actor, vault));
        let target_perms = actor_distinct.then(|| {
            vault_perm_set_from_somad(&policy.grant_vault_perms(&target_principal, vault))
        });
        let delegator_perms: Vec<_> = ctx
            .delegators
            .iter()
            .map(|d| vault_perm_set_from_somad(&policy.grant_vault_perms(d, vault)))
            .collect();
        let viewer_perms: Vec<_> = ctx
            .channel_viewers
            .iter()
            .map(|v| vault_perm_set_from_somad(&policy.grant_vault_perms(v, vault)))
            .collect();
        let peer_ceil = ctx.peer_ceiling.as_ref().map(|c| {
            c.vault_ceiling.get(vault).map_or(
                synapse::security_kernel::VaultPermSet::EMPTY,
                vault_perm_set_from_somad,
            )
        });
        let eff = synapse::security_kernel::evaluate_vault_obo_kernel(
            actor_perms,
            target_perms,
            &delegator_perms,
            &viewer_perms,
            ws_ok,
            peer_ceil,
            policy.profile_vault_gate(ctx.profile_id, vault),
            policy.read_only_vaults.contains(vault),
            allow_admin,
        );
        if !eff.is_empty() {
            vault_perms.insert(vault.clone(), somad_from_vault_perm_set(eff));
        }
    }

    let ask_before_required =
        requested_action.is_some_and(|action| target.ask_before.contains(action));

    EffectiveScope {
        tier,
        vault_perms,
        ask_before_required,
    }
}

/// Checks `contact = "internal"` isolation (`INV-AUTH-08`) and directional policy edges.
pub fn check_internal_bot_route(
    _policy: &CompiledPolicy,
    caller_bot: &CompiledBot,
    target_bot: &CompiledBot,
    direction: HandoffDirection,
) -> Result<(), ErrorCode> {
    let target_ref = format!("bot:{}", target_bot.slug);
    let edge_allowed = match direction {
        HandoffDirection::Upward => caller_bot.upward.contains(&target_ref),
        HandoffDirection::Lateral => caller_bot.lateral.contains(&target_ref),
        HandoffDirection::Downward => caller_bot.downward.contains(&target_ref),
        HandoffDirection::CrossServer => false,
    };
    if !edge_allowed {
        return Err(ErrorCode::Forbidden);
    }
    if target_bot.contact == ContactVisibility::Internal {
        // Exclusively literal `internal_senders` UUID + lateral/downward edge.
        let dir_ok = matches!(
            direction,
            HandoffDirection::Lateral | HandoffDirection::Downward
        );
        if !dir_ok || !target_bot.internal_senders.contains(&caller_bot.id) {
            return Err(ErrorCode::Forbidden);
        }
    }
    Ok(())
}

/// Advances hop counter and enforces cycle/hop/worker-depth invariants (`INV-AUTH-07`).
pub fn advance_hop_context(
    policy: &CompiledPolicy,
    ctx: &AuthContext,
    caller_bot_slug: Option<&str>,
    target_bot_id: Uuid,
    is_subworker: bool,
    peer_max_hops: Option<u8>,
) -> Result<AuthContext, ErrorCode> {
    if ctx.active_handoff_ancestors.contains(&target_bot_id) {
        return Err(ErrorCode::Forbidden);
    }
    let bot_max_hops = caller_bot_slug
        .and_then(|s| policy.bots_by_slug.get(s))
        .and_then(|b| b.max_hops);
    let mut effective_max = policy.max_hops;
    if let Some(bm) = bot_max_hops {
        effective_max = effective_max.min(bm);
    }
    if let Some(pm) = peer_max_hops {
        effective_max = effective_max.min(pm);
    }
    if let Some(pc) = &ctx.peer_ceiling {
        effective_max = effective_max.min(pc.max_hops);
    }

    let mut next = ctx.clone();
    if is_subworker {
        // Sub-workers inherit parent `hops` WITHOUT reset.
        let next_depth = ctx
            .worker_depth
            .checked_add(1)
            .ok_or(ErrorCode::Forbidden)?;
        if next_depth > policy.worker_max_depth {
            return Err(ErrorCode::Forbidden);
        }
        let next_count = ctx
            .workers_spawned
            .checked_add(1)
            .ok_or(ErrorCode::Forbidden)?;
        if next_count > policy.workers_per_task {
            return Err(ErrorCode::Forbidden);
        }
        next.worker_depth = next_depth;
        next.workers_spawned = next_count;
    } else {
        let next_hops = ctx.hops.checked_add(1).ok_or(ErrorCode::Forbidden)?;
        if next_hops > effective_max {
            return Err(ErrorCode::Forbidden);
        }
        next.hops = next_hops;
    }
    next.active_handoff_ancestors.push(target_bot_id);
    Ok(next)
}

/// Canonical viewer ID encoding preventing cross-host UUID collisions.
///
/// Local principals encode as `"person:<uuid>"` or `"bot:<uuid>"`.
/// Remote `PeerTls` principals (`p.issuer != local_host_id`) encode as
/// `"peer:<issuer_host_id>:person:<uuid>"` or `"peer:<issuer_host_id>:bot:<uuid>"`.
pub fn canonical_viewer_id(local_host_id: Uuid, p: &AuthPrincipal) -> String {
    let kind = if p.kind == PrincipalKind::Bot {
        "bot"
    } else {
        "person"
    };
    if p.issuer == local_host_id {
        format!("{kind}:{}", p.id)
    } else {
        format!("peer:{}:{kind}:{}", p.issuer, p.id)
    }
}

/// Verifies a human-only approval decision (`INV-AUTH-02`).
#[allow(clippy::too_many_arguments)]
pub fn decide_approval(
    policy: &CompiledPolicy,
    approver_trust: TransportTrust,
    approver_role: &ConnectionRole,
    approver_principal: &AuthPrincipal,
    target_bot_slug: &str,
    required_approver_circles: &[String],
    bound_payload_sha256: &str,
    supplied_payload_sha256: &str,
    bound_policy_generation: u64,
) -> Result<(), ErrorCode> {
    if approver_trust != TransportTrust::LocalUnixOwner
        && approver_trust != TransportTrust::PairedTls
    {
        return Err(ErrorCode::Forbidden);
    }
    if approver_role.effective_role() != &ConnectionRole::Operator {
        return Err(ErrorCode::Forbidden);
    }
    if approver_principal.kind != PrincipalKind::Human
        || approver_principal.issuer != policy.host_id
    {
        return Err(ErrorCode::Forbidden);
    }
    if bound_policy_generation != policy.policy_generation {
        return Err(ErrorCode::ApprovalExpired);
    }
    if !crate::fs_util::constant_time_eq(
        bound_payload_sha256.as_bytes(),
        supplied_payload_sha256.as_bytes(),
    ) {
        return Err(ErrorCode::Forbidden);
    }
    if let Some(bot) = policy.bots_by_slug.get(target_bot_slug)
        && !bot.approvers.is_empty()
        && !bot.approvers.contains(approver_principal)
    {
        return Err(ErrorCode::Forbidden);
    }
    for circle_ref in required_approver_circles {
        let slug = circle_ref.strip_prefix("circle:").unwrap_or(circle_ref);
        let allowed = policy
            .circles
            .get(slug)
            .is_some_and(|members| members.contains(approver_principal));
        if !allowed {
            return Err(ErrorCode::Forbidden);
        }
    }
    Ok(())
}

/// Verifies the full 6-check single-flight group-room approval authority (`INV-PAIR-06`).
#[allow(clippy::too_many_arguments)]
pub fn decide_group_approval(
    policy: &CompiledPolicy,
    approver_trust: TransportTrust,
    approver_role: &ConnectionRole,
    approver_principal: &AuthPrincipal,
    initiator_principal: Option<&AuthPrincipal>,
    require_distinct_approver: bool,
    target_bot_slug: &str,
    required_approver_circles: &[String],
    bound_payload_sha256: &str,
    supplied_payload_sha256: &str,
    bound_policy_generation: u64,
    bound_roster_revision: u64,
    current_roster_revision: u64,
) -> Result<(), ErrorCode> {
    // Checks 1, 3, 4, payload hash, and policy_generation:
    decide_approval(
        policy,
        approver_trust,
        approver_role,
        approver_principal,
        target_bot_slug,
        required_approver_circles,
        bound_payload_sha256,
        supplied_payload_sha256,
        bound_policy_generation,
    )?;
    // Check 2: caller holds GrantTier(caller, bot) == Approve.
    if !target_bot_slug.is_empty()
        && policy.grant_tier(approver_principal, target_bot_slug) != BotCapTier::Approve
    {
        return Err(ErrorCode::Forbidden);
    }
    // Check 5: bound_roster_revision matches current room.roster_revision.
    if bound_roster_revision != current_roster_revision {
        return Err(ErrorCode::ApprovalExpired);
    }
    // Check 6: two-person distinct-approver rule when enabled.
    if require_distinct_approver
        && let Some(initiator) = initiator_principal
        && initiator == approver_principal
    {
        return Err(ErrorCode::Forbidden);
    }
    Ok(())
}

/// Scans text for high-entropy credentials without ever returning or logging secret bytes.
pub fn contains_secret_material(text: &str) -> bool {
    const PREFIXES: &[&str] = &["sdt_", "sbt_", "spt_", "sk-", "ghp_", "AKIA"];
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return true;
    }
    for prefix in PREFIXES {
        if let Some(idx) = text.find(prefix) {
            let tail = &text[idx + prefix.len()..];
            let token_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if token_len >= 16 {
                return true;
            }
        }
    }
    let lower = text.to_ascii_lowercase();
    if let Some(idx) = lower.find("bearer ") {
        let tail = &text[idx + 7..];
        let token_len = tail
            .bytes()
            .take_while(|b| !b.is_ascii_whitespace())
            .count();
        if token_len >= 20 {
            return true;
        }
    }
    false
}

/// Outcome of the 4-rule shared-vault promotion & declassification gate (`INV-AUTH-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionDecision {
    AutoAdmit,
    HeldForPromotionApproval,
    Forbidden,
}

/// Evaluates the 4-rule promotion gate strictly top-to-bottom (`docs/architecture/authorization.md` §4.4).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_promotion_gate(
    eff_target_perms: &BTreeSet<VaultPerm>,
    target_read_only: bool,
    target_write_policy: VaultWritePolicy,
    target_publish_gate_pr_approval: bool,
    target_readers: &BTreeSet<Uuid>,
    subject_ids: &BTreeSet<Uuid>,
    taint: &TaintLabel,
    content: &str,
) -> PromotionDecision {
    // Rule 1: Hard refusal.
    if !eff_target_perms.contains(&VaultPerm::Write)
        || target_read_only
        || taint.peer_tainted
        || taint.secret_candidate
        || contains_secret_material(content)
    {
        return PromotionDecision::Forbidden;
    }

    // Rule 2: Mandatory approval gate.
    let audience_widened = !target_readers.is_subset(&taint.conf_audience);
    let outside_subject = !subject_ids.is_subset(&taint.conf_audience);
    if target_publish_gate_pr_approval
        || target_write_policy == VaultWritePolicy::RequireApproval
        || audience_widened
        || outside_subject
        || taint.integrity_tier < IntegrityTier::T2Agent
    {
        return PromotionDecision::HeldForPromotionApproval;
    }

    // Rule 3: Auto-admit.
    if target_write_policy == VaultWritePolicy::AutoWithinAudience
        && !audience_widened
        && taint.integrity_tier >= IntegrityTier::T2Agent
        && !taint.peer_tainted
        && !outside_subject
    {
        return PromotionDecision::AutoAdmit;
    }

    // Rule 4: Fail-safe default fallback.
    PromotionDecision::HeldForPromotionApproval
}

/// Evaluates outbound peer authorization (`INV-AUTH-09`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_outbound_peer_grant(
    policy: &CompiledPolicy,
    peer_alias: &str,
    initiator: &AuthPrincipal,
    sending_bot_slug: &str,
    remote_target_id: Uuid,
    action: PeerAction,
    hops: u8,
    now_unix: i64,
) -> Result<(Uuid, u64, u8), ErrorCode> {
    let peer = policy
        .peers_by_alias
        .get(peer_alias)
        .ok_or(ErrorCode::Forbidden)?;
    let bot = policy
        .bots_by_slug
        .get(sending_bot_slug)
        .ok_or(ErrorCode::Forbidden)?;
    let remote_addr = format!(
        "{}@{}",
        // check cross_server policy
        peer.outbound_grants
            .iter()
            .find_map(|g| g.remote_target_ids.get(&remote_target_id))
            .map(|a| a.split_once('@').map_or(a.as_str(), |(n, _)| n))
            .ok_or(ErrorCode::Forbidden)?,
        peer.daemon_name
    );
    let cross_ref = format!("bot:{remote_addr}");
    if !bot.cross_server.contains(&cross_ref) && !bot.cross_server.contains(&remote_addr) {
        return Err(ErrorCode::Forbidden);
    }
    for grant in &peer.outbound_grants {
        if let Some(exp) = grant.expires_at_unix
            && now_unix >= exp
        {
            continue;
        }
        if !grant.allowed_initiators.contains(initiator) {
            continue;
        }
        if !grant.sending_bot_slugs.contains(sending_bot_slug) {
            continue;
        }
        if !grant.remote_target_ids.contains_key(&remote_target_id) {
            continue;
        }
        if !grant.allowed_actions.contains(&action) {
            continue;
        }
        if hops == 0 || hops > grant.max_hops {
            continue;
        }
        return Ok((peer.enrollment_id, peer.grant_revision, grant.max_hops));
    }
    Err(ErrorCode::Forbidden)
}

/// Evaluates bot-independent inbound peer grant attenuation for `catalog_read` and `vault_*`
/// actions (permits `target_bots = []` Vault-only or Catalog-only peer shares).
pub fn evaluate_bilateral_peer_action_grant(
    policy: &CompiledPolicy,
    peer_host_id: Uuid,
    caller: &AuthPrincipal,
    action: PeerAction,
    hops: u8,
    now_unix: i64,
) -> Result<PeerCeiling, ErrorCode> {
    let alias = policy
        .peers_by_host_id
        .get(&peer_host_id)
        .ok_or(ErrorCode::Forbidden)?;
    let peer = policy
        .peers_by_alias
        .get(alias)
        .ok_or(ErrorCode::Forbidden)?;
    for grant in &peer.inbound_grants {
        if let Some(exp) = grant.expires_at_unix
            && now_unix >= exp
        {
            continue;
        }
        if !grant.allowed_callers.contains(caller) {
            continue;
        }
        if !grant.allowed_actions.contains(&action) {
            continue;
        }
        if hops == 0 || hops > grant.max_hops || hops > policy.max_hops {
            continue;
        }
        return Ok(PeerCeiling {
            enrollment_id: peer.enrollment_id,
            grant_id: grant.id,
            grant_revision: peer.grant_revision,
            max_tier: grant.max_tier.min(BotCapTier::Act),
            max_hops: grant.max_hops,
            vault_ceiling: grant.vault_ceiling.clone(),
            tracker_ceiling: grant.tracker_ceiling.clone(),
        });
    }
    Err(ErrorCode::Forbidden)
}

/// Evaluates effective Vault permissions for `ctx` independently of whether any bots are configured.
///
/// Intersects `ctx.actor`, every `ctx.delegators`, every `ctx.channel_viewers`,
/// `policy.vault_workspaces` (`WsCeiling`), any `ctx.peer_ceiling.vault_ceiling`,
/// profile ceiling, and `policy.read_only_vaults`.
pub fn evaluate_effective_vault_scope(
    policy: &CompiledPolicy,
    ctx: &AuthContext,
    candidate_vaults: &[String],
) -> BTreeMap<String, BTreeSet<VaultPerm>> {
    if ctx.channel_viewers.is_empty() {
        return BTreeMap::new();
    }
    let allow_admin = ctx.actor.kind == PrincipalKind::Human && ctx.peer_ceiling.is_none();
    let mut out = BTreeMap::new();
    for vref in candidate_vaults {
        let ws_ok = policy
            .vault_workspaces
            .get(vref)
            .is_none_or(|required_ws| ctx.workspace_id == Some(*required_ws));
        let actor_perms = vault_perm_set_from_somad(&policy.grant_vault_perms(&ctx.actor, vref));
        let delegator_perms: Vec<_> = ctx
            .delegators
            .iter()
            .map(|d| vault_perm_set_from_somad(&policy.grant_vault_perms(d, vref)))
            .collect();
        let viewer_perms: Vec<_> = ctx
            .channel_viewers
            .iter()
            .map(|v| vault_perm_set_from_somad(&policy.grant_vault_perms(v, vref)))
            .collect();
        let peer_ceil = ctx.peer_ceiling.as_ref().map(|c| {
            c.vault_ceiling.get(vref).map_or(
                synapse::security_kernel::VaultPermSet::EMPTY,
                vault_perm_set_from_somad,
            )
        });
        let eff = synapse::security_kernel::evaluate_vault_obo_kernel(
            actor_perms,
            None,
            &delegator_perms,
            &viewer_perms,
            ws_ok,
            peer_ceil,
            policy.profile_vault_gate(ctx.profile_id, vref),
            policy.read_only_vaults.contains(vref),
            allow_admin,
        );
        if !eff.is_empty() {
            out.insert(vref.clone(), somad_from_vault_perm_set(eff));
        }
    }
    out
}

/// Evaluates inbound peer grant attenuation (`INV-AUTH-09`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_bilateral_peer_grant(
    policy: &CompiledPolicy,
    peer_host_id: Uuid,
    caller: &AuthPrincipal,
    target_bot_slug: &str,
    action: PeerAction,
    hops: u8,
    now_unix: i64,
) -> Result<PeerCeiling, ErrorCode> {
    let alias = policy
        .peers_by_host_id
        .get(&peer_host_id)
        .ok_or(ErrorCode::Forbidden)?;
    let peer = policy
        .peers_by_alias
        .get(alias)
        .ok_or(ErrorCode::Forbidden)?;
    let target_bot = policy
        .bots_by_slug
        .get(target_bot_slug)
        .ok_or(ErrorCode::NotFound)?;
    if target_bot.contact == ContactVisibility::Internal {
        return Err(ErrorCode::Forbidden);
    }
    for grant in &peer.inbound_grants {
        if let Some(exp) = grant.expires_at_unix
            && now_unix >= exp
        {
            continue;
        }
        if !grant.allowed_callers.contains(caller) {
            continue;
        }
        if !grant.target_bot_slugs.contains(target_bot_slug) {
            continue;
        }
        if !grant.allowed_actions.contains(&action) {
            continue;
        }
        if hops == 0 || hops > grant.max_hops || hops > policy.max_hops {
            continue;
        }
        return Ok(PeerCeiling {
            enrollment_id: peer.enrollment_id,
            grant_id: grant.id,
            grant_revision: peer.grant_revision,
            max_tier: grant.max_tier.min(BotCapTier::Act),
            max_hops: grant.max_hops,
            vault_ceiling: grant.vault_ceiling.clone(),
            tracker_ceiling: grant.tracker_ceiling.clone(),
        });
    }
    Err(ErrorCode::Forbidden)
}

/// Durable approval attestation carried inside a `ScopeAssertion`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalAttestation {
    pub approval_id: Uuid,
    pub approver_principal_id: Uuid,
    pub payload_sha256: String,
    pub approved_at: Timestamp,
}

/// Ed25519-signed capability envelope sent from `somad` to `engramd` (`docs/architecture/authorization.md` §3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeAssertion {
    pub assertion_id: Uuid,
    pub issuer_host_id: HostId,
    pub turn_id: Uuid,
    pub actor: AuthPrincipal,
    pub delegators: Vec<AuthPrincipal>,
    pub channel_viewers: BTreeSet<Uuid>,
    pub workspace_id: Option<WorkspaceId>,
    pub vault_grants: BTreeMap<String, BTreeSet<VaultPerm>>,
    pub max_classification: Classification,
    pub policy_generation: u64,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint: Option<synapse::engram::TaintLabel>,
    pub approval: Option<ApprovalAttestation>,
    pub ed25519_sig: String,
}

impl ScopeAssertion {
    fn canonical_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct CanonicalPayload<'a> {
            assertion_id: Uuid,
            issuer_host_id: HostId,
            turn_id: Uuid,
            actor: &'a AuthPrincipal,
            delegators: &'a [AuthPrincipal],
            channel_viewers: &'a BTreeSet<Uuid>,
            workspace_id: Option<WorkspaceId>,
            vault_grants: &'a BTreeMap<String, BTreeSet<VaultPerm>>,
            max_classification: Classification,
            policy_generation: u64,
            issued_at: &'a Timestamp,
            expires_at: &'a Timestamp,
            taint: &'a Option<synapse::engram::TaintLabel>,
            approval: &'a Option<ApprovalAttestation>,
        }
        serde_json::to_vec(&CanonicalPayload {
            assertion_id: self.assertion_id,
            issuer_host_id: self.issuer_host_id,
            turn_id: self.turn_id,
            actor: &self.actor,
            delegators: &self.delegators,
            channel_viewers: &self.channel_viewers,
            workspace_id: self.workspace_id,
            vault_grants: &self.vault_grants,
            max_classification: self.max_classification,
            policy_generation: self.policy_generation,
            issued_at: &self.issued_at,
            expires_at: &self.expires_at,
            taint: &self.taint,
            approval: &self.approval,
        })
        .expect("canonical ScopeAssertion JSON serialization cannot fail")
    }

    /// Verifies the Ed25519 signature, issuer match, TTL bound (`<= 60s`), and generation floor.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        min_policy_generation: u64,
        now_unix: i64,
    ) -> Result<(), ErrorCode> {
        if self.policy_generation < min_policy_generation {
            return Err(ErrorCode::Forbidden);
        }
        let issued =
            parse_rfc3339_unix_secs(self.issued_at.as_str()).map_err(|_| ErrorCode::Malformed)?;
        let expires =
            parse_rfc3339_unix_secs(self.expires_at.as_str()).map_err(|_| ErrorCode::Malformed)?;
        if expires < issued || expires - issued > MAX_ASSERTION_TTL_SECS {
            return Err(ErrorCode::Forbidden);
        }
        if now_unix >= expires {
            return Err(ErrorCode::Forbidden);
        }
        let sig_bytes = hex_decode(&self.ed25519_sig).map_err(|_| ErrorCode::Malformed)?;
        let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| ErrorCode::Malformed)?;
        let signature = Signature::from_bytes(&sig_array);
        verifying_key
            .verify(&self.canonical_bytes(), &signature)
            .map_err(|_| ErrorCode::Forbidden)
    }
}

/// Ed25519 signing identity for `ScopeAssertion` minting and `PeerTls` channel-binding proofs.
#[derive(Clone)]
pub struct HostSigningKey {
    signing_key: SigningKey,
}

impl HostSigningKey {
    /// Loads a `0600` hex-encoded Ed25519 seed from `path`, or generates and persists a new one.
    pub fn load_or_generate(path: &Path) -> std::io::Result<Self> {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let trimmed = raw.trim();
            let bytes = hex_decode(trimmed)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let seed: [u8; 32] = bytes.try_into().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Ed25519 key file must contain 32-byte hex seed",
                )
            })?;
            return Ok(Self {
                signing_key: SigningKey::from_bytes(&seed),
            });
        }
        let key = SigningKey::generate(&mut OsRng);
        let hex = hex_encode(&key.to_bytes());
        write_private_atomic(path, format!("{hex}\n").as_bytes())?;
        Ok(Self { signing_key: key })
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn pubkey_sha256_hex(&self) -> String {
        sha256_hex(self.signing_key.verifying_key().as_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    /// Mints a signed `ScopeAssertion` (`TTL <= 60s`).
    #[allow(clippy::too_many_arguments)]
    pub fn mint_assertion(
        &self,
        host_id: HostId,
        turn_id: Uuid,
        ctx: &AuthContext,
        vault_grants: BTreeMap<String, BTreeSet<VaultPerm>>,
        max_classification: Classification,
        ttl_secs: i64,
        approval: Option<ApprovalAttestation>,
    ) -> ScopeAssertion {
        self.mint_assertion_with_taint(
            host_id,
            turn_id,
            ctx,
            vault_grants,
            max_classification,
            ttl_secs,
            None,
            approval,
        )
    }

    /// Mints a signed `ScopeAssertion` (`TTL <= 60s`) carrying an optional turn [`synapse::engram::TaintLabel`].
    #[allow(clippy::too_many_arguments)]
    pub fn mint_assertion_with_taint(
        &self,
        host_id: HostId,
        turn_id: Uuid,
        ctx: &AuthContext,
        vault_grants: BTreeMap<String, BTreeSet<VaultPerm>>,
        max_classification: Classification,
        ttl_secs: i64,
        taint: Option<synapse::engram::TaintLabel>,
        approval: Option<ApprovalAttestation>,
    ) -> ScopeAssertion {
        let clamped_ttl = ttl_secs.clamp(1, MAX_ASSERTION_TTL_SECS);
        let now = now_unix_secs();
        let mut assertion = ScopeAssertion {
            assertion_id: Uuid::now_v7(),
            issuer_host_id: host_id,
            turn_id,
            actor: ctx.actor,
            delegators: ctx.delegators.clone(),
            channel_viewers: ctx.channel_viewers.iter().map(|p| p.id).collect(),
            workspace_id: ctx.workspace_id,
            vault_grants,
            max_classification,
            policy_generation: ctx.policy_generation,
            issued_at: format_unix_secs(now),
            expires_at: format_unix_secs(now + clamped_ttl),
            taint,
            approval,
            ed25519_sig: String::new(),
        };
        let sig = self.sign(&assertion.canonical_bytes());
        assertion.ed25519_sig = hex_encode(&sig);
        assertion
    }
}

/// Durable monotonic `policy_generation` epoch (`<state_dir>/policy_epoch.json`, `0600`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PolicyEpochFile {
    policy_generation: u64,
    pending_invalidation: bool,
    #[serde(default)]
    pending_revoked_enrollments: Vec<Uuid>,
    #[serde(default)]
    pending_revoked_daemons: Vec<String>,
    #[serde(default)]
    pending_revoked_by_enrollment: BTreeMap<Uuid, String>,
    #[serde(default)]
    applied_invite_activations: BTreeMap<Uuid, u64>,
}

impl PolicyEpochFile {
    fn sync_daemons(&mut self) {
        let mut daemons: Vec<String> = Vec::new();
        for d in self.pending_revoked_by_enrollment.values() {
            if !d.is_empty() && !daemons.contains(d) {
                daemons.push(d.clone());
            }
        }
        self.pending_revoked_daemons = daemons;
    }
}

/// Manages strictly monotonically increasing `policy_generation` and crash-replay markers,
/// coordinating concurrent processes via an exclusive lockfile and re-reading before each write.
pub struct PolicyEpochStore {
    path: PathBuf,
    lock_path: PathBuf,
    state: PolicyEpochFile,
}

impl PolicyEpochStore {
    fn read_state(path: &Path) -> std::io::Result<PolicyEpochFile> {
        Ok(
            read_json_optional::<PolicyEpochFile>(path)?.unwrap_or(PolicyEpochFile {
                policy_generation: 0,
                pending_invalidation: false,
                pending_revoked_enrollments: Vec::new(),
                pending_revoked_daemons: Vec::new(),
                pending_revoked_by_enrollment: BTreeMap::new(),
                applied_invite_activations: BTreeMap::new(),
            }),
        )
    }

    fn with_lock<T, F: FnOnce(&mut PolicyEpochFile) -> std::io::Result<T>>(
        path: &Path,
        lock_path: &Path,
        f: F,
    ) -> std::io::Result<(PolicyEpochFile, T)> {
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        lock_file.lock()?;
        let mut state = Self::read_state(path)?;
        let out = f(&mut state)?;
        write_json_atomic(path, &state)?;
        let _ = lock_file.unlock();
        Ok((state, out))
    }

    /// Opens `<state_dir>/policy_epoch.json` and increments `policy_generation` by `1` immediately.
    pub fn open_and_bump(state_dir: &Path) -> std::io::Result<Self> {
        let path = state_dir.join("policy_epoch.json");
        let lock_path = state_dir.join("policy_epoch.lock");
        let (state, ()) = Self::with_lock(&path, &lock_path, |state| {
            state.policy_generation = state.policy_generation.saturating_add(1);
            Ok(())
        })?;
        Ok(Self {
            path,
            lock_path,
            state,
        })
    }

    pub fn generation(&self) -> u64 {
        self.state.policy_generation
    }

    pub fn pending_invalidation(&self) -> bool {
        self.state.pending_invalidation
    }

    pub fn pending_revoked_ids(&self) -> Vec<Uuid> {
        self.state.pending_revoked_enrollments.clone()
    }

    pub fn pending_revoked_daemons(&self) -> Vec<String> {
        self.state.pending_revoked_daemons.clone()
    }

    pub fn pending_revoked_by_enrollment(&self) -> Vec<(Uuid, String)> {
        self.state
            .pending_revoked_by_enrollment
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// Increments `policy_generation` once per `activation_id` and persists with `fsync`.
    /// Retries for the same `activation_id` return the already-recorded generation without bumping.
    pub fn bump_for_activation(&mut self, activation_id: Uuid) -> std::io::Result<u64> {
        let (state, out_gen) = Self::with_lock(&self.path, &self.lock_path, |state| {
            if let Some(&existing) = state.applied_invite_activations.get(&activation_id) {
                return Ok(existing);
            }
            state.policy_generation = state.policy_generation.saturating_add(1);
            let new_gen = state.policy_generation;
            state
                .applied_invite_activations
                .insert(activation_id, new_gen);
            Ok(new_gen)
        })?;
        self.state = state;
        Ok(out_gen)
    }

    /// Increments `policy_generation` and persists with `fsync`.
    pub fn bump(&mut self) -> std::io::Result<u64> {
        let (state, new_gen) = Self::with_lock(&self.path, &self.lock_path, |state| {
            state.policy_generation = state.policy_generation.saturating_add(1);
            Ok(state.policy_generation)
        })?;
        self.state = state;
        Ok(new_gen)
    }

    /// Step 1 of `revoke_enrollment`: bump epoch, mark `pending_invalidation = true`, `fsync`.
    pub fn begin_revocation(&mut self, enrollment_id: Uuid) -> std::io::Result<u64> {
        self.begin_revocation_with_daemon(enrollment_id, "")
    }

    /// Step 1 of `revoke_enrollment` with durable daemon name scoped to `enrollment_id`.
    pub fn begin_revocation_with_daemon(
        &mut self,
        enrollment_id: Uuid,
        daemon_name: &str,
    ) -> std::io::Result<u64> {
        let (state, new_gen) = Self::with_lock(&self.path, &self.lock_path, |state| {
            state.policy_generation = state.policy_generation.saturating_add(1);
            state.pending_invalidation = true;
            if !state.pending_revoked_enrollments.contains(&enrollment_id) {
                state.pending_revoked_enrollments.push(enrollment_id);
            }
            if !daemon_name.is_empty() {
                state
                    .pending_revoked_by_enrollment
                    .insert(enrollment_id, daemon_name.to_owned());
                state.sync_daemons();
            }
            Ok(state.policy_generation)
        })?;
        self.state = state;
        Ok(new_gen)
    }

    /// Clears the pending cancellation daemon entry for `enrollment_id` once its handoffs have
    /// been durably cancelled, preventing delayed Engram acks from cancelling replacement work.
    pub fn clear_pending_daemon(&mut self, enrollment_id: Uuid) -> std::io::Result<()> {
        let (state, ()) = Self::with_lock(&self.path, &self.lock_path, |state| {
            state.pending_revoked_by_enrollment.remove(&enrollment_id);
            state.sync_daemons();
            Ok(())
        })?;
        self.state = state;
        Ok(())
    }

    /// Step 6 of `revoke_enrollment`: clear `pending_invalidation` after `engramd` ack, `fsync`.
    pub fn complete_revocation(&mut self, enrollment_id: Uuid) -> std::io::Result<()> {
        let (state, ()) = Self::with_lock(&self.path, &self.lock_path, |state| {
            state
                .pending_revoked_enrollments
                .retain(|id| *id != enrollment_id);
            state.pending_revoked_by_enrollment.remove(&enrollment_id);
            state.sync_daemons();
            state.pending_invalidation = !state.pending_revoked_enrollments.is_empty();
            Ok(())
        })?;
        self.state = state;
        Ok(())
    }
}

/// Optional `0600` SHA-256 hash-chained JSONL authorization audit ledger.
#[allow(clippy::struct_excessive_bools)]
pub struct AuditLedger {
    path: PathBuf,
    hash_chained: bool,
    log_admissions: bool,
    log_denials: bool,
    prev_hash: String,
    seen_keys: std::collections::HashSet<String>,
    loaded: bool,
}

#[derive(Debug, Serialize)]
struct AuditEntry<'a> {
    timestamp: String,
    policy_generation: u64,
    actor: Uuid,
    delegator_chain: &'a [Uuid],
    action: &'a str,
    target: &'a str,
    admitted: bool,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotency_key: Option<&'a str>,
    prev_hash: &'a str,
    entry_hash: String,
}

impl AuditLedger {
    pub fn open(
        path: PathBuf,
        hash_chained: bool,
        log_admissions: bool,
        log_denials: bool,
    ) -> Self {
        let mut ledger = Self {
            path,
            hash_chained,
            log_admissions,
            log_denials,
            prev_hash: "0".repeat(64),
            seen_keys: std::collections::HashSet::new(),
            loaded: false,
        };
        let _ = ledger.reload_from_disk();
        ledger
    }

    fn reload_from_disk(&mut self) -> std::io::Result<()> {
        let contents = match std::fs::read_to_string(&self.path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.prev_hash = "0".repeat(64);
                self.seen_keys.clear();
                self.loaded = true;
                return Ok(());
            }
            Err(e) => {
                self.loaded = false;
                return Err(e);
            }
        };
        let mut prev_hash = "0".repeat(64);
        let mut seen_keys = std::collections::HashSet::new();
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if self.hash_chained
                    && let Some(h) = val.get("entry_hash").and_then(|v| v.as_str())
                {
                    h.clone_into(&mut prev_hash);
                }
                if let Some(k) = val.get("idempotency_key").and_then(|v| v.as_str()) {
                    seen_keys.insert(k.to_owned());
                }
            }
        }
        self.prev_hash = prev_hash;
        self.seen_keys = seen_keys;
        self.loaded = true;
        Ok(())
    }

    fn file_needs_leading_newline(&self) -> std::io::Result<bool> {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let len = file.metadata()?.len();
        if len == 0 {
            return Ok(false);
        }
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0u8; 1];
        file.read_exact(&mut last)?;
        Ok(last[0] != b'\n')
    }

    pub fn record(
        &mut self,
        policy_generation: u64,
        actor: Uuid,
        action: &str,
        target: &str,
        admitted: bool,
        reason: &str,
    ) -> std::io::Result<()> {
        self.record_with_delegators(
            policy_generation,
            actor,
            &[],
            action,
            target,
            admitted,
            reason,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_with_delegators(
        &mut self,
        policy_generation: u64,
        actor: Uuid,
        delegator_chain: &[Uuid],
        action: &str,
        target: &str,
        admitted: bool,
        reason: &str,
    ) -> std::io::Result<()> {
        self.record_with_key(
            None,
            policy_generation,
            actor,
            delegator_chain,
            action,
            target,
            admitted,
            reason,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_with_key(
        &mut self,
        idempotency_key: Option<&str>,
        policy_generation: u64,
        actor: Uuid,
        delegator_chain: &[Uuid],
        action: &str,
        target: &str,
        admitted: bool,
        reason: &str,
    ) -> std::io::Result<()> {
        if (admitted && !self.log_admissions) || (!admitted && !self.log_denials) {
            return Ok(());
        }
        if !self.loaded {
            self.reload_from_disk()?;
        }
        if let Some(key) = idempotency_key
            && self.seen_keys.contains(key)
        {
            return Ok(());
        }
        let needs_leading_newline = self.file_needs_leading_newline()?;
        let timestamp = format_unix_secs(now_unix_secs()).as_str().to_owned();
        let prev = if self.hash_chained {
            self.prev_hash.as_str()
        } else {
            ""
        };
        let hash_input = format!(
            "{timestamp}|{policy_generation}|{actor}|{delegator_chain:?}|{action}|{target}|{admitted}|{reason}|{prev}"
        );
        let entry_hash = sha256_hex(hash_input.as_bytes());
        let entry = AuditEntry {
            timestamp,
            policy_generation,
            actor,
            delegator_chain,
            action,
            target,
            admitted,
            reason,
            idempotency_key,
            prev_hash: prev,
            entry_hash: entry_hash.clone(),
        };
        let mut line = Vec::new();
        if needs_leading_newline {
            line.push(b'\n');
        }
        serde_json::to_writer(&mut line, &entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        line.push(b'\n');
        let mut file = open_private_append(&self.path)?;
        file.write_all(&line)?;
        file.sync_all()?;
        if self.hash_chained {
            self.prev_hash = entry_hash;
        }
        if let Some(key) = idempotency_key {
            self.seen_keys.insert(key.to_owned());
        }
        Ok(())
    }
}

/// Helper wrapping an `Arc<CompiledPolicy>` for lock-free reads.
pub type PolicySnapshot = Arc<CompiledPolicy>;
