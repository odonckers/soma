//! `profiles_spaces` RPC handlers, authorization gates, and state transitions (`ADR-0012`).
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::needless_lifetimes,
    clippy::map_unwrap_or,
    clippy::unnecessary_literal_unwrap,
    clippy::assigning_clones
)]

use std::collections::{BTreeMap, BTreeSet};

use synapse::error::ErrorCode;
use synapse::ids::{BotId, CommandId, DaemonName, HostId, IssueId, ProjectId};
use synapse::somad::{
    BotAssignedTasksView, BotConfigView, BotHarnessScope, BotInspectorSnapshotData, BotRoleWire,
    CatalogAvailability, CatalogBotEntry, CostStatusWire, DelegationEdge, DelegationGraph,
    EffectiveBotTierWire, FavoriteBotEntry, InspectorActivityItem, InspectorCostUsage,
    InspectorSelection, IntakePolicyWire, MainThreadBinding, NodePanelView, PlacementDeltaEntry,
    ProfileSummary, ProfileView, ProjectAssignmentTarget, ProviderOverrideSummary, RoutingReceipt,
    RoutingReceiptStatus, SlotAssignOutcome, SlotTargetSection, SomadEvent, SomadRequest,
    SomadResponse, SpacePlacementKind, SpaceRecord, SquadIntakeItem, TeamAssignmentsView,
};
use synapse::visibility::{ConnectionRole, ContactVisibility, TransportTrust};
use uuid::Uuid;

use crate::authz::{
    AuthContext, AuthPrincipal, Classification, CompiledPolicy, evaluate_effective_vault_scope,
};
use crate::config::{
    BotConcurrencyConfig, BotPersonaConfig, BotRoleConfig, IntakePolicyConfig, PrincipalKind,
    ProfileDefaultsConfig, ProviderOverrideConfig, SomadConfig, SpaceConfig, SpacePlacementConfig,
    SpacePlacementKindConfig, VaultPerm as ConfigVaultPerm, default_profile_id, default_space_id,
    derive_profile_id, serialize_config_toml, validate_and_expand,
};

fn cfg_vault_perm_to_wire(p: ConfigVaultPerm) -> synapse::engram::VaultPerm {
    match p {
        ConfigVaultPerm::Read => synapse::engram::VaultPerm::Read,
        ConfigVaultPerm::Prime => synapse::engram::VaultPerm::Prime,
        ConfigVaultPerm::Write => synapse::engram::VaultPerm::Write,
        ConfigVaultPerm::Admin => synapse::engram::VaultPerm::Admin,
    }
}

fn wire_vault_perm_to_cfg(p: synapse::engram::VaultPerm) -> ConfigVaultPerm {
    match p {
        synapse::engram::VaultPerm::Read => ConfigVaultPerm::Read,
        synapse::engram::VaultPerm::Prime => ConfigVaultPerm::Prime,
        synapse::engram::VaultPerm::Write => ConfigVaultPerm::Write,
        synapse::engram::VaultPerm::Admin => ConfigVaultPerm::Admin,
    }
}
use crate::fs_util::{format_unix_secs, now_unix_secs, write_private_atomic};
use crate::server::{ConnectionContext, SomadNode, map_err_tuple};
use crate::store::EventStore;

type RpcError = (ErrorCode, String);

/// Returns `true` when `req` belongs to the `"profiles_spaces"` extension capability.
pub fn is_profiles_spaces_request(req: &SomadRequest) -> bool {
    matches!(
        req,
        SomadRequest::ListProfiles
            | SomadRequest::GetProfile { .. }
            | SomadRequest::CreateProfile { .. }
            | SomadRequest::UpdateProfile { .. }
            | SomadRequest::DeleteProfile { .. }
            | SomadRequest::ListSpaces { .. }
            | SomadRequest::CreateSpace { .. }
            | SomadRequest::UpdateSpace { .. }
            | SomadRequest::ReorderSpaces { .. }
            | SomadRequest::DeleteSpace { .. }
            | SomadRequest::ListFavorites { .. }
            | SomadRequest::PinFavoriteBot { .. }
            | SomadRequest::UnpinFavoriteBot { .. }
            | SomadRequest::ReorderFavorites { .. }
            | SomadRequest::PlaceBot { .. }
            | SomadRequest::ReorderTeamFolder { .. }
            | SomadRequest::UpdateBotPersona { .. }
            | SomadRequest::GetNodePanel { .. }
            | SomadRequest::GetBotAssignedTasks { .. }
            | SomadRequest::SetBotConcurrencyLimits { .. }
            | SomadRequest::ListTeamAssignments { .. }
            | SomadRequest::GetBotInspectorSnapshot { .. }
            | SomadRequest::RouteMainChatInput { .. }
            | SomadRequest::RerouteRoutingReceipt { .. }
            | SomadRequest::InspectRoutingReceipt { .. }
            | SomadRequest::GetBotConfig { .. }
            | SomadRequest::UpdateBotConfig { .. }
            | SomadRequest::AssignTaskToSlot { .. }
            | SomadRequest::AssignProjectToBotOrTeam { .. }
    )
}

/// Converts config `BotRoleConfig` to wire `BotRoleWire`.
pub fn bot_role_wire(r: BotRoleConfig) -> BotRoleWire {
    match r {
        BotRoleConfig::Worker => BotRoleWire::Worker,
        BotRoleConfig::Lead => BotRoleWire::Lead,
    }
}

/// Converts config `IntakePolicyConfig` to wire `IntakePolicyWire`.
pub fn intake_policy_wire(p: IntakePolicyConfig) -> IntakePolicyWire {
    match p {
        IntakePolicyConfig::TriageOnly => IntakePolicyWire::TriageOnly,
        IntakePolicyConfig::AutoDispatch => IntakePolicyWire::AutoDispatch,
    }
}

/// Converts wire `IntakePolicyWire` to config `IntakePolicyConfig`.
fn intake_policy_cfg(p: IntakePolicyWire) -> IntakePolicyConfig {
    match p {
        IntakePolicyWire::TriageOnly => IntakePolicyConfig::TriageOnly,
        IntakePolicyWire::AutoDispatch => IntakePolicyConfig::AutoDispatch,
    }
}

/// Finds `(slug, profile_cfg)` matching `profile_id`, synthesizing a default profile when empty.
pub fn resolve_profile_by_id<'a>(
    cfg: &'a SomadConfig,
    profile_id: Uuid,
) -> Option<(String, ProfileDefaultsConfig)> {
    for (slug, prof) in &cfg.profiles {
        let id = prof
            .id
            .unwrap_or_else(|| derive_profile_id(cfg.host.id, slug));
        if id == profile_id {
            return Some((slug.clone(), prof.clone()));
        }
    }
    if cfg.profiles.is_empty() && profile_id == default_profile_id(cfg.host.id) {
        return Some((
            "default".to_owned(),
            ProfileDefaultsConfig {
                id: Some(profile_id),
                display_name: Some("Default".to_owned()),
                spaces: vec![SpaceConfig {
                    id: default_space_id(cfg.host.id),
                    name: "General".to_owned(),
                    cue: "GN".to_owned(),
                    accent_token: None,
                    sort_order: 0,
                    placements: Vec::new(),
                }],
                ..ProfileDefaultsConfig::default()
            },
        ));
    }
    None
}

fn summarize_provider(ov: &ProviderOverrideConfig) -> ProviderOverrideSummary {
    ProviderOverrideSummary {
        command: ov.command.clone(),
        args: ov.args.clone(),
        env_keys: ov.env.keys().cloned().collect(),
        model: ov.model.clone(),
    }
}

fn is_human_owner(policy: &CompiledPolicy, ctx: &ConnectionContext, actor: &AuthPrincipal) -> bool {
    actor.kind == PrincipalKind::Human
        && !matches!(ctx.role, ConnectionRole::Agent)
        && policy
            .circles
            .get("owner")
            .is_some_and(|owners| owners.contains(actor))
}

fn is_local_human_owner(
    policy: &CompiledPolicy,
    ctx: &ConnectionContext,
    actor: &AuthPrincipal,
) -> bool {
    ctx.trust == TransportTrust::LocalUnixOwner
        && ctx.role == ConnectionRole::Operator
        && is_human_owner(policy, ctx, actor)
}

fn caller_principal(policy: &CompiledPolicy, ctx: &ConnectionContext) -> AuthPrincipal {
    if ctx.role == ConnectionRole::Agent {
        AuthPrincipal::local_bot(policy.host_id, ctx.principal_uuid)
    } else {
        AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid)
    }
}

fn build_profile_view(
    host_id: Uuid,
    slug: &str,
    prof: &ProfileDefaultsConfig,
    policy_generation: u64,
) -> ProfileView {
    let profile_id = prof.id.unwrap_or_else(|| derive_profile_id(host_id, slug));
    let vault_ceiling = prof
        .vault_ceiling
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                v.iter()
                    .copied()
                    .map(cfg_vault_perm_to_wire)
                    .collect::<BTreeSet<_>>(),
            )
        })
        .collect();
    ProfileView {
        profile_id,
        slug: slug.to_owned(),
        display_name: prof.display_name.clone().unwrap_or_else(|| slug.to_owned()),
        cue: prof.cue.clone().unwrap_or_else(|| {
            slug.chars()
                .take(2)
                .collect::<String>()
                .to_ascii_uppercase()
        }),
        accent_token: prof.accent_token.clone(),
        layout_revision: prof.layout_revision,
        allowed_hosts: prof
            .allowed_hosts
            .as_ref()
            .map(|v| v.iter().copied().map(HostId::from_uuid).collect())
            .unwrap_or_default(),
        allowed_vaults: prof.allowed_vaults.clone().unwrap_or_default(),
        vault_ceiling,
        harness: prof.harness.clone(),
        provider: prof.provider.as_ref().map(summarize_provider),
        policy_generation,
    }
}

fn build_space_records(
    host_id: Uuid,
    profile_id: Uuid,
    prof: &ProfileDefaultsConfig,
) -> Vec<SpaceRecord> {
    let mut spaces: Vec<SpaceRecord> = if prof.spaces.is_empty() {
        vec![SpaceRecord {
            profile_id,
            space_id: default_space_id(host_id),
            name: "General".to_owned(),
            cue: "GN".to_owned(),
            accent_token: None,
            sort_order: 0,
            layout_revision: prof.layout_revision,
        }]
    } else {
        prof.spaces
            .iter()
            .map(|s| SpaceRecord {
                profile_id,
                space_id: s.id,
                name: s.name.clone(),
                cue: s.cue.clone(),
                accent_token: s.accent_token.clone(),
                sort_order: s.sort_order,
                layout_revision: prof.layout_revision,
            })
            .collect()
    };
    spaces.sort_by_key(|s| (s.sort_order, s.space_id));
    spaces
}

/// Public helper returning Profile-scoped, visibility-filtered favorites for `GetCatalog`.
pub fn build_favorites_for_catalog(
    cfg: &SomadConfig,
    policy: &CompiledPolicy,
    actor: &AuthPrincipal,
    profile_id: Uuid,
    prof: &ProfileDefaultsConfig,
) -> Vec<FavoriteBotEntry> {
    build_favorites(cfg, policy, actor, profile_id, prof)
}

fn resolve_project_intake_policy(
    cfg: &SomadConfig,
    project_id: ProjectId,
    lead_cfg: Option<&crate::config::BotConfig>,
) -> IntakePolicyWire {
    let proj_policy = cfg
        .projects
        .iter()
        .find(|(slug, p)| {
            let resolved = p
                .id
                .unwrap_or_else(|| Uuid::new_v5(&cfg.host.id, format!("proj:{slug}").as_bytes()));
            resolved == project_id.as_uuid()
        })
        .and_then(|(_, p)| p.intake_policy);
    proj_policy
        .or_else(|| lead_cfg.and_then(|b| b.intake_policy))
        .map(intake_policy_wire)
        .unwrap_or(IntakePolicyWire::TriageOnly)
}

fn build_favorites(
    cfg: &SomadConfig,
    policy: &CompiledPolicy,
    actor: &AuthPrincipal,
    profile_id: Uuid,
    prof: &ProfileDefaultsConfig,
) -> Vec<FavoriteBotEntry> {
    let local_host = HostId::from_uuid(policy.host_id);
    let daemon_name = DaemonName::parse(&cfg.host.name)
        .unwrap_or_else(|_| DaemonName::parse("local").expect("valid"));
    let mut favs = Vec::new();
    for f in &prof.favorites {
        if !policy.profile_allows_host(Some(profile_id), f.target_host_id) {
            continue;
        }
        let target_host_id = HostId::from_uuid(f.target_host_id);
        let bot_id = BotId::from_uuid(f.bot_id);
        let display_name = if target_host_id == local_host {
            let Some(slug) = policy.bots_by_id.get(&f.bot_id) else {
                continue;
            };
            let Some(cbot) = policy.bots_by_slug.get(slug) else {
                continue;
            };
            if cbot.contact != ContactVisibility::Public {
                continue;
            }
            if policy.grant_tier(actor, slug) == crate::config::BotCapTier::None {
                continue;
            }
            cfg.bots
                .get(slug)
                .and_then(|b| b.display_name.clone())
                .unwrap_or_else(|| slug.clone())
        } else {
            bot_id.to_string()
        };
        favs.push(FavoriteBotEntry {
            profile_id,
            target_host_id,
            bot_id,
            bot_display_name: display_name,
            daemon_name: daemon_name.clone(),
            sort_order: f.sort_order,
        });
    }
    favs.sort_by_key(|f| (f.sort_order, f.target_host_id, f.bot_id));
    favs
}

fn ensure_mutable_profile<'a>(
    cfg: &'a mut SomadConfig,
    profile_id: Uuid,
) -> Result<(String, &'a mut ProfileDefaultsConfig), RpcError> {
    if cfg.profiles.is_empty() && profile_id == default_profile_id(cfg.host.id) {
        cfg.profiles.insert(
            "default".to_owned(),
            ProfileDefaultsConfig {
                id: Some(profile_id),
                display_name: Some("Default".to_owned()),
                spaces: vec![SpaceConfig {
                    id: default_space_id(cfg.host.id),
                    name: "General".to_owned(),
                    cue: "GN".to_owned(),
                    accent_token: None,
                    sort_order: 0,
                    placements: Vec::new(),
                }],
                ..ProfileDefaultsConfig::default()
            },
        );
    }
    let found_slug = cfg.profiles.iter().find_map(|(s, p)| {
        let id = p.id.unwrap_or_else(|| derive_profile_id(cfg.host.id, s));
        (id == profile_id).then_some(s.clone())
    });
    let Some(slug) = found_slug else {
        return Err((ErrorCode::NotFound, "profile not found".to_owned()));
    };
    let prof = cfg.profiles.get_mut(&slug).expect("present");
    if prof.spaces.is_empty() {
        prof.spaces.push(SpaceConfig {
            id: default_space_id(cfg.host.id),
            name: "General".to_owned(),
            cue: "GN".to_owned(),
            accent_token: None,
            sort_order: 0,
            placements: Vec::new(),
        });
    }
    Ok((slug, prof))
}

fn check_layout_revision(expected: u64, actual: u64) -> Result<(), RpcError> {
    if expected != actual {
        return Err((
            ErrorCode::RevisionConflict,
            format!("expected layout_revision {expected}, actual is {actual}"),
        ));
    }
    Ok(())
}

fn bot_visible_catalog_entry(
    cfg: &SomadConfig,
    policy: &CompiledPolicy,
    store: &EventStore,
    actor: &AuthPrincipal,
    slug: &str,
) -> Option<CatalogBotEntry> {
    let cbot = policy.bots_by_slug.get(slug)?;
    if cbot.contact != ContactVisibility::Public {
        return None;
    }
    let tier = policy.grant_tier(actor, slug).min(cbot.tier_ceiling);
    let wire_tier = match tier {
        crate::config::BotCapTier::None => return None,
        crate::config::BotCapTier::Observe => EffectiveBotTierWire::Observe,
        crate::config::BotCapTier::Chat => EffectiveBotTierWire::Chat,
        crate::config::BotCapTier::Act => EffectiveBotTierWire::Act,
        crate::config::BotCapTier::Approve => EffectiveBotTierWire::Approve,
    };
    let bcfg = cfg.bots.get(slug);
    let bid = BotId::from_uuid(cbot.id);
    let bk = bid.to_string();
    let host_id = HostId::from_uuid(policy.host_id);
    let role = bcfg
        .map(|b| bot_role_wire(b.bot_role))
        .unwrap_or(BotRoleWire::Worker);
    let waiting_count = store
        .state()
        .bot_waiting_queue
        .get(&bk)
        .map_or(0, |v| v.len() as u32);
    let in_progress_count = store
        .state()
        .bot_in_progress_queue
        .get(&bk)
        .map_or(0, |v| v.len() as u32);
    let addr = synapse::ids::QualifiedAddress::parse(&format!("{slug}@{}", cfg.host.name))
        .unwrap_or_else(|_| synapse::ids::QualifiedAddress::parse("bot@local").expect("valid"));
    Some(CatalogBotEntry {
        host_id,
        bot_id: bid,
        address: addr,
        display_name: bcfg
            .and_then(|b| b.display_name.clone())
            .unwrap_or_else(|| slug.to_owned()),
        visibility: cbot.contact,
        squad_ids: Vec::new(),
        space_placements: Vec::new(),
        availability: CatalogAvailability::Online,
        workload: if in_progress_count > 0 {
            synapse::somad::BotWorkload::Working
        } else if waiting_count > 0 {
            synapse::somad::BotWorkload::Queued
        } else {
            synapse::somad::BotWorkload::Idle
        },
        bot_role: role,
        direct_chat_allowed: bcfg.is_none_or(|b| b.direct_chat_allowed),
        waiting_count,
        in_progress_count,
        max_waiting: if role == BotRoleWire::Lead {
            None
        } else {
            bcfg.and_then(|b| b.concurrency.and_then(|c| c.max_waiting))
        },
        max_in_progress: if role == BotRoleWire::Lead {
            None
        } else {
            bcfg.and_then(|b| b.concurrency.and_then(|c| c.max_in_progress))
        },
        avatar_cue: bcfg.and_then(|b| b.persona.as_ref().and_then(|p| p.avatar_cue.clone())),
        bio: bcfg.and_then(|b| b.persona.as_ref().and_then(|p| p.bio.clone())),
        effective_tier: wire_tier,
        effective_actions: BTreeSet::new(),
        ask_before: BTreeSet::new(),
        capabilities: BTreeSet::new(),
        policy_generation: policy.policy_generation,
    })
}

fn build_delegation_graph(
    policy: &CompiledPolicy,
    actor: &AuthPrincipal,
    target_bot_slug: &str,
) -> DelegationGraph {
    let host_id = HostId::from_uuid(policy.host_id);
    let mut can_talk_to = Vec::new();
    let Some(cbot) = policy.bots_by_slug.get(target_bot_slug) else {
        return DelegationGraph::default();
    };
    let mut outbound: BTreeSet<String> = BTreeSet::new();
    outbound.extend(cbot.upward.iter().cloned());
    outbound.extend(cbot.lateral.iter().cloned());
    outbound.extend(cbot.downward.iter().cloned());
    for raw in outbound {
        let slug = raw.strip_prefix("bot:").unwrap_or(&raw);
        let Some(peer_bot) = policy.bots_by_slug.get(slug) else {
            continue;
        };
        // Intersect with viewer visibility — omit private/internal completely (`PS-14`).
        if peer_bot.contact != ContactVisibility::Public {
            continue;
        }
        if policy.grant_tier(actor, slug) == crate::config::BotCapTier::None {
            continue;
        }
        can_talk_to.push(DelegationEdge {
            principal_id: format!("bot:{slug}"),
            display_name: peer_bot.display_name.clone(),
            target_host_id: Some(host_id),
            bot_id: Some(BotId::from_uuid(peer_bot.id)),
            kind: "bot".to_owned(),
        });
    }
    let mut delegated_by = Vec::new();
    if actor.kind == PrincipalKind::Human
        && policy.grant_tier(actor, target_bot_slug) != crate::config::BotCapTier::None
    {
        let label = policy
            .humans_by_id
            .get(&actor.id)
            .cloned()
            .unwrap_or_else(|| actor.id.to_string());
        delegated_by.push(DelegationEdge {
            principal_id: format!("human:{label}"),
            display_name: label,
            target_host_id: Some(host_id),
            bot_id: None,
            kind: "human".to_owned(),
        });
    }
    DelegationGraph {
        can_talk_to,
        delegated_by,
    }
}

/// Builds a `BotInspectorSnapshotData` payload for both RPC and subscription paths.
pub async fn build_bot_inspector_snapshot(
    node: &SomadNode,
    ctx: &ConnectionContext,
    profile_id: Uuid,
    target_host_id: HostId,
    bot_id: BotId,
    selection_generation: u64,
    selection: InspectorSelection,
) -> Result<BotInspectorSnapshotData, RpcError> {
    let policy = node.policy.read().await.clone();
    let cfg = node.live_config.read().await.clone();
    let actor = caller_principal(&policy, ctx);
    let host_id = HostId::from_uuid(policy.host_id);
    if target_host_id != host_id
        || !policy.profile_allows_host(Some(profile_id), target_host_id.as_uuid())
    {
        return Err((
            ErrorCode::NotFound,
            "target host not accessible in profile".to_owned(),
        ));
    }
    let Some(bot_slug) = policy.bots_by_id.get(&bot_id.as_uuid()).cloned() else {
        return Err((ErrorCode::NotFound, "bot not found".to_owned()));
    };
    let bcfg = cfg.bots.get(&bot_slug);
    let bot_role = bcfg
        .map(|b| bot_role_wire(b.bot_role))
        .unwrap_or(BotRoleWire::Worker);
    let direct_chat_allowed = bcfg.is_none_or(|b| b.direct_chat_allowed);

    if matches!(selection, InspectorSelection::MainThread { .. }) && !direct_chat_allowed {
        if let Some(ref mut ledger) = *node.audit.lock().await {
            let _ = ledger.record(
                policy.policy_generation,
                ctx.principal_uuid,
                "bot_inspector.main_thread",
                &format!("profile={profile_id} bot={bot_slug}"),
                false,
                "direct_chat_allowed is false",
            );
        }
        return Err((
            ErrorCode::Forbidden,
            "direct chat is disabled for this bot".to_owned(),
        ));
    }

    let (main_thread_binding, active_run_id, up_next, activity, active_schedules) = {
        let mut store = node.store.write().await;
        let binding =
            if direct_chat_allowed && matches!(selection, InspectorSelection::MainThread { .. }) {
                let label = format!(
                    "{} — Main chat",
                    bcfg.and_then(|b| b.display_name.clone())
                        .unwrap_or_else(|| bot_slug.clone())
                );
                let sess = store
                    .ensure_bot_main_thread(policy.host_id, profile_id, bot_id, &label)
                    .map_err(|e| (ErrorCode::Internal, format!("session lookup failed: {e}")))?;
                Some(MainThreadBinding {
                    session_id: sess.session_id,
                    thread_id: sess.thread_id,
                    label: "Main chat".to_owned(),
                })
            } else {
                None
            };
        let active_run_id = match &selection {
            InspectorSelection::Task { task_id, run_id } => run_id.or_else(|| {
                store
                    .state()
                    .run_order
                    .iter()
                    .rev()
                    .filter_map(|rid| store.state().runs.get(rid))
                    .find(|r| r.issue_id == *task_id)
                    .map(|r| r.run_id)
            }),
            InspectorSelection::MainThread { .. } => None,
        };
        let up_next = store
            .state()
            .bot_up_next_queue
            .get(&bot_id.to_string())
            .cloned()
            .unwrap_or_default();
        let activity: Vec<InspectorActivityItem> = store
            .state()
            .activity
            .iter()
            .rev()
            .take(10)
            .map(|a| InspectorActivityItem {
                sequence: a.sequence,
                action: a.action.clone(),
                summary: a.summary.clone(),
                timestamp: a.timestamp.clone(),
            })
            .collect();
        let active_schedules = store
            .state()
            .autopilots
            .values()
            .filter(|a| a.target_bot_id == bot_id && a.enabled)
            .cloned()
            .collect();
        (binding, active_run_id, up_next, activity, active_schedules)
    };

    let mut evaluated_epochs = BTreeMap::new();
    evaluated_epochs.insert(host_id, policy.policy_generation);

    Ok(BotInspectorSnapshotData {
        profile_id,
        target_host_id,
        bot_id,
        bot_role,
        direct_chat_allowed,
        selection_generation,
        selection,
        main_thread_binding,
        active_run_id,
        cost_usage: InspectorCostUsage {
            cost_status: CostStatusWire::Unreported,
            amount_micros: None,
            input_tokens: 0,
            output_tokens: 0,
        },
        activity,
        up_next,
        active_schedules,
        delegation_graph: build_delegation_graph(&policy, &actor, &bot_slug),
        evaluated_epochs,
    })
}

async fn persist_config_change(
    node: &SomadNode,
    candidate: SomadConfig,
) -> Result<(SomadConfig, std::sync::Arc<CompiledPolicy>, u64), RpcError> {
    persist_config_change_with_soul(node, candidate, None).await
}

struct SoulWrite<'a> {
    path: &'a std::path::Path,
    new_bytes: &'a [u8],
    expected_prev_bytes: Option<&'a [u8]>,
}

async fn persist_config_change_with_soul(
    node: &SomadNode,
    candidate: SomadConfig,
    soul_write: Option<SoulWrite<'_>>,
) -> Result<(SomadConfig, std::sync::Arc<CompiledPolicy>, u64), RpcError> {
    let rendered =
        serialize_config_toml(&candidate).map_err(|e| (ErrorCode::Malformed, e.to_string()))?;
    let parsed = crate::config::parse_config(&rendered)
        .map_err(|e| (ErrorCode::Malformed, e.to_string()))?;
    let _validated = validate_and_expand(&parsed, node.owner.as_ref())
        .map_err(|e| (ErrorCode::Malformed, e.to_string()))?;
    let current_gen = node.policy.read().await.policy_generation;
    let _check = CompiledPolicy::compile(&parsed, node.owner.as_ref(), current_gen)
        .map_err(|e| (ErrorCode::Malformed, e.to_string()))?;
    let mut live_cfg_guard = node.live_config.write().await;
    let mut policy_guard = node.policy.write().await;
    let mut epoch_guard = node.epoch_store.lock().await;
    if let Some(ref sw) = soul_write {
        let current_disk_bytes = match std::fs::read(sw.path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err((ErrorCode::Internal, format!("soul.md read failed: {e}")));
            }
        };
        if current_disk_bytes.as_deref() != sw.expected_prev_bytes {
            return Err((
                ErrorCode::RevisionConflict,
                "soul.md changed concurrently while waiting for config lock".to_owned(),
            ));
        }
    }
    let new_gen = epoch_guard
        .bump()
        .map_err(|e| (ErrorCode::Internal, format!("epoch bump failed: {e}")))?;
    let new_policy = std::sync::Arc::new(
        CompiledPolicy::compile(&parsed, node.owner.as_ref(), new_gen)
            .map_err(|e| (ErrorCode::Internal, e.to_string()))?,
    );
    if let Some(parent) = node
        .config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        && !parent.exists()
    {
        crate::fs_util::ensure_private_dir(parent)
            .map_err(|e| (ErrorCode::Internal, e.to_string()))?;
    }
    if let Some(ref sw) = soul_write {
        if let Some(parent) = sw.path.parent().filter(|p| !p.as_os_str().is_empty())
            && !parent.exists()
        {
            crate::fs_util::ensure_private_dir(parent)
                .map_err(|e| (ErrorCode::Internal, format!("soul dir failed: {e}")))?;
        }
        write_private_atomic(sw.path, sw.new_bytes)
            .map_err(|e| (ErrorCode::Internal, format!("soul.md write failed: {e}")))?;
    }
    if let Err(e) = write_private_atomic(&node.config_path, rendered.as_bytes()) {
        if let Some(ref sw) = soul_write {
            match sw.expected_prev_bytes {
                Some(bytes) => {
                    let _ = write_private_atomic(sw.path, bytes);
                }
                None => {
                    let _ = std::fs::remove_file(sw.path);
                }
            }
        }
        return Err((ErrorCode::Internal, format!("config write failed: {e}")));
    }
    *live_cfg_guard = parsed.clone();
    *policy_guard = new_policy.clone();
    Ok((parsed, new_policy, new_gen))
}

async fn rollback_config_change(
    node: &SomadNode,
    prev_cfg: SomadConfig,
    prev_policy: std::sync::Arc<CompiledPolicy>,
) {
    if let Ok(rendered) = toml::to_string_pretty(&prev_cfg) {
        let _ = write_private_atomic(&node.config_path, rendered.as_bytes());
    }
    *node.live_config.write().await = prev_cfg;
    *node.policy.write().await = prev_policy;
}

fn build_catalog_spaces(
    host_id: HostId,
    profile_id: Uuid,
    prof: &ProfileDefaultsConfig,
) -> Vec<synapse::somad::CatalogSpaceEntry> {
    build_space_records(host_id.as_uuid(), profile_id, prof)
        .into_iter()
        .map(|s| synapse::somad::CatalogSpaceEntry {
            profile_id: s.profile_id,
            space_id: s.space_id,
            name: s.name,
            cue: s.cue,
            accent_token: s.accent_token,
            sort_order: s.sort_order,
            layout_revision: s.layout_revision,
            source_host_ids: vec![host_id],
            visible_counts: synapse::somad::CatalogCounts::default(),
        })
        .collect()
}

/// Returns true only when `text` starts with an affirmative imperative task verb
/// and contains no negation or uncertainty markers.
fn is_clear_dispatch_intent(text: &str) -> bool {
    const UNCERTAIN_WORDS: &[&str] = &[
        "maybe",
        "might",
        "later",
        "revisit",
        "undecided",
        "unsure",
        "possibly",
        "perhaps",
        "someday",
        "tbd",
        "wonder",
        "wondering",
        "not",
        "don't",
        "dont",
        "never",
        "no",
        "stop",
        "cancel",
        "skip",
        "ignore",
        "hold",
        "pause",
        "defer",
        "wait",
    ];
    const ACTION_VERBS: &[&str] = &[
        "assign",
        "create",
        "fix",
        "build",
        "implement",
        "write",
        "update",
        "add",
        "remove",
        "delete",
        "refactor",
        "test",
        "review",
        "investigate",
        "debug",
        "ship",
        "deploy",
        "run",
        "prepare",
        "draft",
        "migrate",
        "optimize",
        "document",
        "patch",
        "resolve",
        "handle",
        "send",
        "make",
    ];
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.ends_with('?') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let uncertainty_phrases = [
        "not sure",
        "don't know",
        "dont know",
        "hold off",
        "think about",
        "should we",
        "could we",
        "do not",
    ];
    if uncertainty_phrases.iter().any(|p| lower.contains(p)) {
        return false;
    }
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'' && c != '@')
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() || words.iter().any(|w| UNCERTAIN_WORDS.contains(w)) {
        return false;
    }
    let mut idx = 0;
    while idx < words.len() {
        let w = words[idx];
        if w == "please" || w == "kindly" || w.starts_with('@') {
            idx += 1;
            continue;
        }
        return ACTION_VERBS.contains(&w);
    }
    false
}

/// Builds a `BotSlotQueueUpdated` stored event placing `issue_id` on `waiting` (or `up_next` if full).
fn build_enqueue_bot_task_event(
    store: &crate::store::EventStore,
    cfg: &SomadConfig,
    bot_slug: &str,
    bot_id: BotId,
    issue_id: IssueId,
) -> crate::store::StoredEvent {
    let bk = bot_id.to_string();
    let mut waiting = store
        .state()
        .bot_waiting_queue
        .get(&bk)
        .cloned()
        .unwrap_or_default();
    let in_progress = store
        .state()
        .bot_in_progress_queue
        .get(&bk)
        .cloned()
        .unwrap_or_default();
    let mut up_next = store
        .state()
        .bot_up_next_queue
        .get(&bk)
        .cloned()
        .unwrap_or_default();
    waiting.retain(|id| *id != issue_id);
    up_next.retain(|id| *id != issue_id);
    let max_w = cfg
        .bots
        .get(bot_slug)
        .and_then(|b| b.concurrency)
        .and_then(|c| c.max_waiting);
    if max_w.is_some_and(|m| waiting.len() as u32 >= m) {
        up_next.push(issue_id);
    } else {
        waiting.push(issue_id);
    }
    crate::store::StoredEvent::BotSlotQueueUpdated {
        bot_id,
        waiting,
        in_progress,
        up_next,
    }
}

fn resolve_bot_soul_path(
    node: &SomadNode,
    bcfg: &crate::config::BotConfig,
    bot_slug: &str,
) -> std::path::PathBuf {
    bcfg.persona
        .as_ref()
        .and_then(|p| p.soul_path.clone())
        .unwrap_or_else(|| {
            node.config_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("bots")
                .join(bot_slug)
                .join("soul.md")
        })
}

/// Reconciles `bots/<slug>/soul.md` on disk against `EventStore::soul_documents`
/// while holding the caller's `store` write guard (preventing TOCTOU races).
fn reconcile_soul_document_locked(
    store: &mut crate::store::EventStore,
    bot_id: BotId,
    soul_path: &std::path::Path,
) -> Result<(String, u64, Option<Vec<u8>>), RpcError> {
    let raw_bytes = match std::fs::read(soul_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err((ErrorCode::Internal, format!("soul.md read failed: {e}")));
        }
    };
    let disk_state = match raw_bytes.as_deref() {
        Some(bytes) => Some(
            std::str::from_utf8(bytes)
                .map(ToOwned::to_owned)
                .map_err(|e| (ErrorCode::Internal, format!("soul.md invalid utf-8: {e}")))?,
        ),
        None => None,
    };
    let (stored_md, stored_rev) = store
        .state()
        .soul_documents
        .get(&bot_id.to_string())
        .cloned()
        .unwrap_or_default();
    match disk_state {
        Some(md) if md != stored_md => {
            let new_rev = stored_rev + 1;
            store
                .update_soul_document(bot_id, md.clone(), new_rev)
                .map_err(|e| (ErrorCode::Internal, format!("soul reconcile failed: {e}")))?;
            Ok((md, new_rev, raw_bytes))
        }
        None if !stored_md.is_empty() => {
            let new_rev = stored_rev + 1;
            store
                .update_soul_document(bot_id, String::new(), new_rev)
                .map_err(|e| (ErrorCode::Internal, format!("soul reconcile failed: {e}")))?;
            Ok((String::new(), new_rev, None))
        }
        _ => Ok((stored_md, stored_rev, raw_bytes)),
    }
}

/// Reconciles `bots/<slug>/soul.md` on disk against `EventStore::soul_documents`.
/// Handles edits, deletions (`NotFound`), and fails closed on other I/O errors.
async fn reconcile_soul_document(
    node: &SomadNode,
    bot_id: BotId,
    soul_path: &std::path::Path,
) -> Result<(String, u64), RpcError> {
    let mut store = node.store.write().await;
    let (md, rev, _) = reconcile_soul_document_locked(&mut store, bot_id, soul_path)?;
    Ok((md, rev))
}

/// Builds a new `IssueRecord` + `InboxItem` + `StoredEvent::IssueCreated`/`InboxUpdated` without writing to WAL.
#[allow(clippy::too_many_arguments)]
fn prepare_new_issue_events(
    store: &crate::store::EventStore,
    project_id: ProjectId,
    title: String,
    description: String,
    properties: BTreeMap<String, String>,
    owner_principal: Uuid,
    inbox_seq: synapse::ids::Sequence,
) -> Result<(synapse::somad::IssueRecord, Vec<crate::store::StoredEvent>), RpcError> {
    let project = store
        .state()
        .projects
        .get(&project_id)
        .ok_or_else(|| (ErrorCode::NotFound, "project not found".to_owned()))?;
    let next_num = store
        .state()
        .issue_counters
        .get(&project_id)
        .copied()
        .unwrap_or(0)
        + 1;
    let key_str = format!("{}-{next_num}", project.key_prefix);
    let key = synapse::ids::IssueKey::parse(&key_str)
        .map_err(|_| (ErrorCode::Malformed, "invalid issue key".to_owned()))?;
    let initial_status = store
        .state()
        .workflows
        .get(&project_id)
        .and_then(|w| w.columns.first())
        .map_or_else(|| "backlog".to_owned(), |c| c.key.clone());
    let now_ts = Ok::<_, String>(format_unix_secs(now_unix_secs()))
        .unwrap_or_else(|_| synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z").expect("valid"));
    let bot_assignee = properties
        .get("assignee_bot_id")
        .and_then(|raw| Uuid::parse_str(raw).ok())
        .map(BotId::from_uuid);
    let issue = synapse::somad::IssueRecord {
        issue_id: IssueId::new_v4(),
        key: key.clone(),
        project_id,
        title: title.clone(),
        description,
        status: initial_status,
        priority: synapse::somad::IssuePriority::Medium,
        parent_id: None,
        stage: None,
        blocked_by: Vec::new(),
        properties,
        external_ref: None,
        human_assignees: Vec::new(),
        bot_assignee,
        labels: Vec::new(),
        sync_state: synapse::tracker::IssueSyncState::default(),
        source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
        revision: 1,
        updated_at: now_ts,
    };
    let inbox_item = synapse::somad::InboxItem {
        issue_id: issue.issue_id,
        issue_key: key,
        title,
        unread: true,
        archived: false,
        subscribed: true,
        snoozed_until: None,
        latest_sequence: inbox_seq,
    };
    let events = vec![
        crate::store::StoredEvent::IssueCreated(issue.clone()),
        crate::store::StoredEvent::InboxUpdated {
            principal: owner_principal,
            item: inbox_item,
        },
    ];
    Ok((issue, events))
}

/// Builds or returns an existing `InternalRoutingThread` session record without writing to WAL.
fn prepare_internal_routing_session(
    store: &crate::store::EventStore,
    host_id: Uuid,
    profile_id: Uuid,
    project_id: ProjectId,
    lead_bot_id: BotId,
    title: String,
) -> (
    synapse::somad::SessionRecord,
    Option<crate::store::StoredEvent>,
) {
    if let Some(existing) = store.state().sessions.values().find(|s| {
        matches!(
            &s.kind,
            synapse::somad::SessionKind::InternalRoutingThread {
                profile_id: p,
                project_id: pr,
                lead_bot_id: lb,
            } if *p == profile_id && *pr == project_id && *lb == lead_bot_id
        )
    }) {
        return (existing.clone(), None);
    }
    let session_id = synapse::ids::SessionId::from_uuid(Uuid::new_v5(
        &host_id,
        format!("internal-routing-session:{profile_id}:{lead_bot_id}:{project_id}").as_bytes(),
    ));
    let thread_id = synapse::ids::ThreadId::from_uuid(Uuid::new_v5(
        &host_id,
        format!("internal-routing-thread:{profile_id}:{lead_bot_id}:{project_id}").as_bytes(),
    ));
    let session = synapse::somad::SessionRecord {
        session_id,
        thread_id,
        kind: synapse::somad::SessionKind::InternalRoutingThread {
            profile_id,
            project_id,
            lead_bot_id,
        },
        title,
        latest_sequence: synapse::ids::Sequence(0),
        peer_tainted: false,
    };
    let evt = crate::store::StoredEvent::SessionCreated(session.clone());
    (session, Some(evt))
}

async fn audit_profiles_spaces(
    node: &SomadNode,
    policy_gen: u64,
    ctx: &ConnectionContext,
    action: &str,
    target: &str,
    allowed: bool,
    reason: &str,
) {
    let delegator_chain: Vec<Uuid> = ctx.delegators.iter().map(|d| d.id).collect();
    let key = format!("{}:{}:{action}", ctx.principal_uuid, Uuid::now_v7());
    let failed = {
        let mut guard = node.audit.lock().await;
        match *guard {
            Some(ref mut ledger) => ledger
                .record_with_key(
                    Some(&key),
                    policy_gen,
                    ctx.principal_uuid,
                    &delegator_chain,
                    action,
                    target,
                    allowed,
                    reason,
                )
                .is_err(),
            None => false,
        }
    };
    if failed {
        let mut store = node.store.write().await;
        let _ = store.record_pending_audit(crate::store::PendingAudit {
            key,
            policy_generation: policy_gen,
            actor: ctx.principal_uuid,
            delegator_chain,
            action: action.to_owned(),
            target: target.to_owned(),
            admitted: allowed,
            reason: reason.to_owned(),
        });
    }
}

fn make_pending_audit(
    policy_gen: u64,
    ctx: &ConnectionContext,
    command_id: CommandId,
    action: &str,
    target: String,
    allowed: bool,
    reason: &str,
) -> crate::store::PendingAudit {
    crate::store::PendingAudit {
        key: format!("{}:{}:{action}", ctx.principal_uuid, command_id.as_uuid()),
        policy_generation: policy_gen,
        actor: ctx.principal_uuid,
        delegator_chain: ctx.delegators.iter().map(|d| d.id).collect(),
        action: action.to_owned(),
        target,
        admitted: allowed,
        reason: reason.to_owned(),
    }
}

pub(crate) async fn flush_pending_audits(node: &SomadNode) {
    let pending = node.store.read().await.pending_audits();
    if pending.is_empty() {
        return;
    }
    let mut flushed = Vec::new();
    {
        let mut ledger_guard = node.audit.lock().await;
        match *ledger_guard {
            Some(ref mut ledger) => {
                for entry in pending {
                    if ledger
                        .record_with_key(
                            Some(&entry.key),
                            entry.policy_generation,
                            entry.actor,
                            &entry.delegator_chain,
                            &entry.action,
                            &entry.target,
                            entry.admitted,
                            &entry.reason,
                        )
                        .is_ok()
                    {
                        flushed.push(entry.key);
                    }
                }
            }
            None => {
                for entry in pending {
                    flushed.push(entry.key);
                }
            }
        }
    }
    if !flushed.is_empty() {
        let mut store = node.store.write().await;
        for key in flushed {
            let _ = store.mark_audit_flushed(&key);
        }
    }
}

async fn check_cached_command(
    node: &SomadNode,
    principal: Uuid,
    command_id: CommandId,
    digest: &str,
) -> Result<Option<SomadResponse>, RpcError> {
    let cached = node
        .store
        .read()
        .await
        .check_command(principal, command_id, digest)
        .map_err(|c| (c, "command_id check failed".to_owned()))?;
    if cached.is_some() {
        flush_pending_audits(node).await;
    }
    Ok(cached)
}

/// Dispatches all `"profiles_spaces"` RPCs with fail-closed authorization and audit logging.
#[allow(clippy::too_many_lines)]
pub async fn handle_request(
    node: &std::sync::Arc<SomadNode>,
    ctx: &ConnectionContext,
    req: &SomadRequest,
    full_digest: String,
) -> Result<
    (
        SomadResponse,
        Vec<synapse::envelopes::EventEnvelope<SomadEvent>>,
    ),
    (ErrorCode, String),
> {
    if !ctx
        .capabilities
        .contains(&synapse::handshake::Capability::ProfilesSpaces)
        || !ctx
            .capabilities
            .contains(&synapse::handshake::Capability::PolicyEpochFence)
    {
        return Err(map_err_tuple(
            ErrorCode::UnsupportedCapability,
            "profiles_spaces requires both profiles_spaces and policy_epoch_fence capabilities",
        ));
    }

    let _reload_guard = node.policy_reload_lock.lock().await;
    let policy = node.policy.read().await.clone();
    let host_id = HostId::from_uuid(policy.host_id);
    let actor = caller_principal(&policy, ctx);
    let mut evaluated_epochs = BTreeMap::new();
    evaluated_epochs.insert(host_id, policy.policy_generation);

    match req {
        SomadRequest::ListProfiles => {
            let cfg = node.live_config.read().await.clone();
            let mut profiles: Vec<ProfileSummary> = if cfg.profiles.is_empty() {
                let pid = default_profile_id(cfg.host.id);
                vec![ProfileSummary {
                    profile_id: pid,
                    slug: "default".to_owned(),
                    display_name: "Default".to_owned(),
                    cue: "DF".to_owned(),
                    accent_token: None,
                    layout_revision: 0,
                    policy_generation: policy.policy_generation,
                }]
            } else {
                cfg.profiles
                    .iter()
                    .map(|(slug, prof)| {
                        let pid = prof
                            .id
                            .unwrap_or_else(|| derive_profile_id(cfg.host.id, slug));
                        ProfileSummary {
                            profile_id: pid,
                            slug: slug.clone(),
                            display_name: prof.display_name.clone().unwrap_or_else(|| slug.clone()),
                            cue: prof.cue.clone().unwrap_or_default(),
                            accent_token: prof.accent_token.clone(),
                            layout_revision: prof.layout_revision,
                            policy_generation: policy.policy_generation,
                        }
                    })
                    .collect()
            };
            profiles.sort_by(|a, b| a.slug.cmp(&b.slug));
            Ok((
                SomadResponse::Profiles {
                    profiles,
                    evaluated_epochs,
                },
                Vec::new(),
            ))
        }
        SomadRequest::GetProfile { profile_id } => {
            let cfg = node.live_config.read().await.clone();
            let Some((slug, prof)) = resolve_profile_by_id(&cfg, *profile_id) else {
                return Err((ErrorCode::NotFound, "profile not found".to_owned()));
            };
            Ok((
                SomadResponse::Profile {
                    profile: build_profile_view(
                        cfg.host.id,
                        &slug,
                        &prof,
                        policy.policy_generation,
                    ),
                    evaluated_epochs,
                },
                Vec::new(),
            ))
        }
        SomadRequest::CreateProfile {
            command_id,
            slug,
            display_name,
            cue,
            accent_token,
            allowed_hosts,
            allowed_vaults,
            vault_ceiling,
            harness,
            provider,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            let touches_exec = harness.is_some() || provider.is_some();
            let authorized = if touches_exec {
                is_local_human_owner(&policy, ctx, &actor)
            } else {
                is_human_owner(&policy, ctx, &actor)
            };
            if !authorized {
                let reason = if touches_exec {
                    "profile execution settings require local human circle:owner"
                } else {
                    "create_profile requires human circle:owner"
                };
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "profiles.create",
                    slug,
                    false,
                    reason,
                )
                .await;
                return Err((ErrorCode::Forbidden, reason.to_owned()));
            }
            let mut candidate = node.live_config.read().await.clone();
            if candidate.profiles.contains_key(slug) {
                return Err((
                    ErrorCode::Malformed,
                    format!("profile '{slug}' already exists"),
                ));
            }
            let pid = derive_profile_id(candidate.host.id, slug);
            let prof = ProfileDefaultsConfig {
                id: Some(pid),
                display_name: Some(display_name.clone()),
                cue: (!cue.is_empty()).then(|| cue.clone()),
                accent_token: accent_token.clone(),
                harness: harness.clone(),
                allowed_hosts: (!allowed_hosts.is_empty())
                    .then(|| allowed_hosts.iter().map(|h| h.as_uuid()).collect()),
                allowed_vaults: (!allowed_vaults.is_empty()).then(|| allowed_vaults.clone()),
                vault_ceiling: vault_ceiling
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            v.iter().copied().map(wire_vault_perm_to_cfg).collect(),
                        )
                    })
                    .collect(),
                provider: provider.as_ref().map(|p| ProviderOverrideConfig {
                    command: p.command.clone(),
                    args: p.args.clone(),
                    model: p.model.clone(),
                    env: p.env.clone(),
                }),
                spaces: vec![SpaceConfig {
                    id: default_space_id(pid),
                    name: "General".to_owned(),
                    cue: "GN".to_owned(),
                    accent_token: None,
                    sort_order: 0,
                    placements: Vec::new(),
                }],
                ..ProfileDefaultsConfig::default()
            };
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            candidate.profiles.insert(slug.clone(), prof.clone());
            let (parsed, _new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let saved = parsed.profiles.get(slug).expect("saved");
            let mut epochs = BTreeMap::new();
            epochs.insert(host_id, new_gen);
            let resp = SomadResponse::Profile {
                profile: build_profile_view(parsed.host.id, slug, saved, new_gen),
                evaluated_epochs: epochs,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "profiles.create",
                format!("profile={pid} command_id={}", command_id.as_uuid()),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::UpdateProfile {
            command_id,
            profile_id,
            expected_layout_revision,
            slug,
            display_name,
            cue,
            accent_token,
            allowed_hosts,
            allowed_vaults,
            vault_ceiling,
            harness,
            provider,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            let touches_exec = harness.is_some() || provider.is_some();
            let touches_isolation = slug.is_some()
                || allowed_hosts.is_some()
                || allowed_vaults.is_some()
                || vault_ceiling.is_some();
            let authorized = if touches_exec {
                is_local_human_owner(&policy, ctx, &actor)
            } else if touches_isolation {
                is_human_owner(&policy, ctx, &actor)
            } else {
                policy.can_write_profile_layout(&actor, *profile_id)
            };
            if !authorized {
                let reason = if touches_exec {
                    "profile execution settings require local human circle:owner"
                } else if touches_isolation {
                    "profile isolation fields require human circle:owner"
                } else {
                    "cross-profile layout mutation denied"
                };
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "profiles.update",
                    &format!("profile={profile_id} command_id={}", command_id.as_uuid()),
                    false,
                    reason,
                )
                .await;
                return Err((ErrorCode::Forbidden, reason.to_owned()));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (cur_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            if let Some(dn) = display_name {
                prof.display_name = Some(dn.clone());
            }
            if let Some(c) = cue {
                prof.cue = Some(c.clone());
            }
            if let Some(at) = accent_token {
                prof.accent_token = at.clone();
            }
            if let Some(ah) = allowed_hosts {
                prof.allowed_hosts = Some(ah.iter().map(|h| h.as_uuid()).collect());
            }
            if let Some(av) = allowed_vaults {
                prof.allowed_vaults = Some(av.clone());
            }
            if let Some(vc) = vault_ceiling {
                prof.vault_ceiling = vc
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            v.iter().copied().map(wire_vault_perm_to_cfg).collect(),
                        )
                    })
                    .collect();
            }
            if let Some(h) = harness {
                prof.harness = h.clone();
            }
            if let Some(p) = provider {
                prof.provider = Some(ProviderOverrideConfig {
                    command: p.command.clone(),
                    args: p.args.clone(),
                    model: p.model.clone(),
                    env: p.env.clone(),
                });
            }
            prof.id.get_or_insert(*profile_id);
            prof.layout_revision += 1;
            let final_slug = if let Some(new_slug) = slug {
                if new_slug != &cur_slug {
                    if candidate.profiles.contains_key(new_slug) {
                        return Err((
                            ErrorCode::Malformed,
                            format!("profile slug '{new_slug}' is already in use"),
                        ));
                    }
                    let moved = candidate.profiles.remove(&cur_slug).expect("present");
                    candidate.profiles.insert(new_slug.clone(), moved);
                }
                new_slug.clone()
            } else {
                cur_slug
            };
            let (parsed, _new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let saved = parsed.profiles.get(&final_slug).expect("saved");
            let mut epochs = BTreeMap::new();
            epochs.insert(host_id, new_gen);
            let resp = SomadResponse::Profile {
                profile: build_profile_view(parsed.host.id, &final_slug, saved, new_gen),
                evaluated_epochs: epochs,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "profiles.update",
                format!(
                    "profile={profile_id} rev={} command_id={}",
                    saved.layout_revision,
                    command_id.as_uuid()
                ),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            if touches_isolation {
                let _ = node.resync_tx.send((
                    policy.host_id,
                    synapse::replay::ResyncReason::VisibilityRevoked,
                ));
            }
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::DeleteProfile {
            command_id,
            profile_id,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !is_human_owner(&policy, ctx, &actor) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "profiles.delete",
                    &format!("profile={profile_id}"),
                    false,
                    "delete_profile requires human circle:owner",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "delete_profile requires human circle:owner".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            if candidate.profiles.len() <= 1 {
                return Err((
                    ErrorCode::Malformed,
                    "cannot delete the last remaining profile".to_owned(),
                ));
            }
            let (slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            candidate.profiles.remove(&slug);
            let (_parsed, _new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let resp = SomadResponse::ProfileDeleted {
                profile_id: *profile_id,
                policy_generation: new_gen,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "profiles.delete",
                format!("profile={profile_id} command_id={}", command_id.as_uuid()),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::ListSpaces { profile_id } => {
            let cfg = node.live_config.read().await.clone();
            let Some((_slug, prof)) = resolve_profile_by_id(&cfg, *profile_id) else {
                return Err((ErrorCode::NotFound, "profile not found".to_owned()));
            };
            let spaces = build_space_records(cfg.host.id, *profile_id, &prof);
            Ok((
                SomadResponse::Spaces {
                    profile_id: *profile_id,
                    layout_revision: prof.layout_revision,
                    spaces,
                    evaluated_epochs,
                },
                Vec::new(),
            ))
        }
        SomadRequest::CreateSpace {
            command_id,
            profile_id,
            name,
            cue,
            accent_token,
            sort_order,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "spaces.create",
                    &format!("profile={profile_id}"),
                    false,
                    "profile_layout:write required",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            let space_id = Uuid::now_v7();
            prof.spaces.push(SpaceConfig {
                id: space_id,
                name: name.clone(),
                cue: cue.clone(),
                accent_token: accent_token.clone(),
                sort_order: *sort_order,
                placements: Vec::new(),
            });
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let (parsed, _new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let resp = SomadResponse::Space {
                space: SpaceRecord {
                    profile_id: *profile_id,
                    space_id,
                    name: name.clone(),
                    cue: cue.clone(),
                    accent_token: accent_token.clone(),
                    sort_order: *sort_order,
                    layout_revision: new_rev,
                },
                policy_generation: new_gen,
            };
            let saved_prof = resolve_profile_by_id(&parsed, *profile_id)
                .map(|(_, p)| p)
                .unwrap_or_default();
            let catalog_spaces = build_catalog_spaces(host_id, *profile_id, &saved_prof);
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: Some(space_id),
                layout_revision: Some(new_rev),
                favorites: None,
                spaces: Some(catalog_spaces),
                changed: Vec::new(),
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "spaces.create",
                format!(
                    "profile={profile_id} space={space_id} rev={new_rev} command_id={}",
                    command_id.as_uuid()
                ),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::UpdateSpace {
            command_id,
            profile_id,
            space_id,
            name,
            cue,
            accent_token,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "spaces.update",
                    &format!(
                        "profile={profile_id} space={space_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    false,
                    "cross-profile layout mutation denied",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            let Some(sp) = prof.spaces.iter_mut().find(|s| s.id == *space_id) else {
                return Err((ErrorCode::NotFound, "space not found".to_owned()));
            };
            if let Some(n) = name {
                sp.name = n.clone();
            }
            if let Some(c) = cue {
                sp.cue = c.clone();
            }
            if let Some(at) = accent_token {
                sp.accent_token = at.clone();
            }
            let sp_snap = sp.clone();
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let (parsed, _new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let resp = SomadResponse::Space {
                space: SpaceRecord {
                    profile_id: *profile_id,
                    space_id: sp_snap.id,
                    name: sp_snap.name,
                    cue: sp_snap.cue,
                    accent_token: sp_snap.accent_token,
                    sort_order: sp_snap.sort_order,
                    layout_revision: new_rev,
                },
                policy_generation: new_gen,
            };
            let saved_prof = resolve_profile_by_id(&parsed, *profile_id)
                .map(|(_, p)| p)
                .unwrap_or_default();
            let catalog_spaces = build_catalog_spaces(host_id, *profile_id, &saved_prof);
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: Some(sp_snap.id),
                layout_revision: Some(new_rev),
                favorites: None,
                spaces: Some(catalog_spaces),
                changed: Vec::new(),
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "spaces.update",
                format!(
                    "profile={profile_id} space={} rev={new_rev} command_id={}",
                    sp_snap.id,
                    command_id.as_uuid()
                ),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::ReorderSpaces {
            command_id,
            profile_id,
            space_ids,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "spaces.reorder",
                    &format!("profile={profile_id} command_id={}", command_id.as_uuid()),
                    false,
                    "cross-profile layout mutation denied",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            for (idx, sid) in space_ids.iter().enumerate() {
                if let Some(sp) = prof.spaces.iter_mut().find(|s| s.id == *sid) {
                    sp.sort_order = (idx as i32) * 10;
                }
            }
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let (parsed, new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let saved = resolve_profile_by_id(&parsed, *profile_id)
                .expect("saved")
                .1;
            let favorites = build_favorites(&parsed, &new_pol, &actor, *profile_id, &saved);
            let catalog_spaces = build_catalog_spaces(host_id, *profile_id, &saved);
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: None,
                layout_revision: Some(new_rev),
                favorites: Some(favorites),
                spaces: Some(catalog_spaces),
                changed: Vec::new(),
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let resp = SomadResponse::LayoutUpdated {
                profile_id: *profile_id,
                space_id: None,
                layout_revision: new_rev,
                issuer_host_id: host_id,
                policy_generation: new_gen,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "spaces.reorder",
                format!("profile={profile_id} rev={new_rev}"),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::DeleteSpace {
            command_id,
            profile_id,
            space_id,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "spaces.delete",
                    &format!(
                        "profile={profile_id} space={space_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    false,
                    "cross-profile layout mutation denied",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            let before = prof.spaces.len();
            prof.spaces.retain(|s| s.id != *space_id);
            if prof.spaces.len() == before {
                return Err((ErrorCode::NotFound, "space not found".to_owned()));
            }
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let (parsed, _new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let saved_prof = resolve_profile_by_id(&parsed, *profile_id)
                .map(|(_, p)| p)
                .unwrap_or_default();
            let catalog_spaces = build_catalog_spaces(host_id, *profile_id, &saved_prof);
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: Some(*space_id),
                layout_revision: Some(new_rev),
                favorites: None,
                spaces: Some(catalog_spaces),
                changed: Vec::new(),
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let resp = SomadResponse::LayoutUpdated {
                profile_id: *profile_id,
                space_id: Some(*space_id),
                layout_revision: new_rev,
                issuer_host_id: host_id,
                policy_generation: new_gen,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "spaces.delete",
                format!(
                    "profile={profile_id} space={space_id} rev={new_rev} command_id={}",
                    command_id.as_uuid()
                ),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::ListFavorites { profile_id } => {
            let cfg = node.live_config.read().await.clone();
            let Some((_slug, prof)) = resolve_profile_by_id(&cfg, *profile_id) else {
                return Err((ErrorCode::NotFound, "profile not found".to_owned()));
            };
            let favorites = build_favorites(&cfg, &policy, &actor, *profile_id, &prof);
            Ok((
                SomadResponse::Favorites {
                    profile_id: *profile_id,
                    layout_revision: prof.layout_revision,
                    favorites,
                    evaluated_epochs,
                },
                Vec::new(),
            ))
        }
        SomadRequest::PinFavoriteBot {
            command_id,
            profile_id,
            target_host_id,
            bot_id,
            sort_order,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "favorites.pin",
                    &format!(
                        "profile={profile_id} target_host_id={target_host_id} bot={bot_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    false,
                    "cross-profile layout mutation denied",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            if !policy.profile_allows_host(Some(*profile_id), target_host_id.as_uuid()) {
                return Err((
                    ErrorCode::Forbidden,
                    "host not allowed in profile".to_owned(),
                ));
            }
            if *target_host_id == host_id && !policy.bots_by_id.contains_key(&bot_id.as_uuid()) {
                return Err((
                    ErrorCode::Malformed,
                    "favorite target must be a known bot".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            prof.favorites.retain(|f| {
                !(f.target_host_id == target_host_id.as_uuid() && f.bot_id == bot_id.as_uuid())
            });
            prof.favorites.push(crate::config::FavoriteBotConfig {
                target_host_id: target_host_id.as_uuid(),
                bot_id: bot_id.as_uuid(),
                sort_order: *sort_order,
            });
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let (parsed, new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let saved = resolve_profile_by_id(&parsed, *profile_id)
                .expect("saved")
                .1;
            let favorites = build_favorites(&parsed, &new_pol, &actor, *profile_id, &saved);
            let resp = SomadResponse::LayoutUpdated {
                profile_id: *profile_id,
                space_id: None,
                layout_revision: new_rev,
                issuer_host_id: host_id,
                policy_generation: new_gen,
            };
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: None,
                layout_revision: Some(new_rev),
                favorites: Some(favorites),
                spaces: None,
                changed: Vec::new(),
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "favorites.pin",
                format!(
                    "profile={profile_id} bot={bot_id} rev={new_rev} command_id={}",
                    command_id.as_uuid()
                ),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::UnpinFavoriteBot {
            command_id,
            profile_id,
            target_host_id,
            bot_id,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "favorites.unpin",
                    &format!(
                        "profile={profile_id} target_host_id={target_host_id} bot={bot_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    false,
                    "cross-profile layout mutation denied",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            prof.favorites.retain(|f| {
                !(f.target_host_id == target_host_id.as_uuid() && f.bot_id == bot_id.as_uuid())
            });
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let (parsed, new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let saved = resolve_profile_by_id(&parsed, *profile_id)
                .expect("saved")
                .1;
            let favorites = build_favorites(&parsed, &new_pol, &actor, *profile_id, &saved);
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: None,
                layout_revision: Some(new_rev),
                favorites: Some(favorites),
                spaces: None,
                changed: Vec::new(),
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let resp = SomadResponse::LayoutUpdated {
                profile_id: *profile_id,
                space_id: None,
                layout_revision: new_rev,
                issuer_host_id: host_id,
                policy_generation: new_gen,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "layout.updated",
                format!("profile={profile_id} rev={new_rev}"),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::ReorderFavorites {
            command_id,
            profile_id,
            ordered,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "favorites.reorder",
                    &format!("profile={profile_id} command_id={}", command_id.as_uuid()),
                    false,
                    "cross-profile layout mutation denied",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            for (idx, hq) in ordered.iter().enumerate() {
                if let Some(f) = prof.favorites.iter_mut().find(|f| {
                    f.target_host_id == hq.host_id.as_uuid() && f.bot_id == hq.resource_id
                }) {
                    f.sort_order = (idx as i32) * 10;
                }
            }
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let (parsed, new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let saved = resolve_profile_by_id(&parsed, *profile_id)
                .expect("saved")
                .1;
            let favorites = build_favorites(&parsed, &new_pol, &actor, *profile_id, &saved);
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: None,
                layout_revision: Some(new_rev),
                favorites: Some(favorites),
                spaces: None,
                changed: Vec::new(),
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let resp = SomadResponse::LayoutUpdated {
                profile_id: *profile_id,
                space_id: None,
                layout_revision: new_rev,
                issuer_host_id: host_id,
                policy_generation: new_gen,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "layout.updated",
                format!("profile={profile_id} rev={new_rev}"),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::PlaceBot {
            command_id,
            profile_id,
            space_id,
            target_host_id,
            bot_id,
            placement,
            sort_order,
            collapsed_default,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "layout.place_bot",
                    &format!(
                        "profile={profile_id} bot={bot_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    false,
                    "cross-profile layout mutation denied",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            if !policy.profile_allows_host(Some(*profile_id), target_host_id.as_uuid()) {
                return Err((
                    ErrorCode::Forbidden,
                    "target host not allowed in profile".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            let Some(sp) = prof.spaces.iter_mut().find(|s| s.id == *space_id) else {
                return Err((ErrorCode::NotFound, "space not found".to_owned()));
            };
            sp.placements.retain(|p| {
                !(p.target_host_id == target_host_id.as_uuid()
                    && p.bot_id == Some(bot_id.as_uuid()))
            });
            sp.placements.push(SpacePlacementConfig {
                target_host_id: target_host_id.as_uuid(),
                bot_id: Some(bot_id.as_uuid()),
                squad_id: None,
                placement: match placement {
                    SpacePlacementKind::TeamFolder => SpacePlacementKindConfig::TeamFolder,
                    SpacePlacementKind::Standalone => SpacePlacementKindConfig::Standalone,
                },
                sort_order: *sort_order,
                collapsed_default: *collapsed_default,
            });
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let (_parsed, _new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let resp = SomadResponse::LayoutUpdated {
                profile_id: *profile_id,
                space_id: Some(*space_id),
                layout_revision: new_rev,
                issuer_host_id: host_id,
                policy_generation: new_gen,
            };
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: Some(*space_id),
                layout_revision: Some(new_rev),
                favorites: None,
                spaces: None,
                changed: vec![PlacementDeltaEntry {
                    target_host_id: *target_host_id,
                    bot_id: Some(*bot_id),
                    squad_id: None,
                    placement: *placement,
                    sort_order: *sort_order,
                    collapsed_default: *collapsed_default,
                }],
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "layout.place_bot",
                format!("profile={profile_id} space={space_id} bot={bot_id} rev={new_rev}"),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::ReorderTeamFolder {
            command_id,
            profile_id,
            space_id,
            target_host_id,
            squad_id,
            member_bot_ids,
            collapsed_default,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "layout.reorder_team_folder",
                    &format!(
                        "profile={profile_id} space={space_id} target_host_id={target_host_id} squad={squad_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    false,
                    "cross-profile layout mutation denied",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_slug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            let Some(sp) = prof.spaces.iter_mut().find(|s| s.id == *space_id) else {
                return Err((ErrorCode::NotFound, "space not found".to_owned()));
            };
            let lead_bot_id = store
                .state()
                .squads
                .get(squad_id)
                .and_then(|sq| sq.leader_bot_id);
            let mut ordered = Vec::new();
            if let Some(lid) = lead_bot_id {
                ordered.push(lid);
            }
            for bid in member_bot_ids {
                if !ordered.contains(bid) {
                    ordered.push(*bid);
                }
            }
            for (idx, bid) in ordered.iter().enumerate() {
                sp.placements.retain(|p| {
                    !(p.target_host_id == target_host_id.as_uuid()
                        && p.bot_id == Some(bid.as_uuid()))
                });
                sp.placements.push(SpacePlacementConfig {
                    target_host_id: target_host_id.as_uuid(),
                    bot_id: Some(bid.as_uuid()),
                    squad_id: Some(squad_id.as_uuid()),
                    placement: SpacePlacementKindConfig::TeamFolder,
                    sort_order: (idx as i32) * 10,
                    collapsed_default: *collapsed_default,
                });
            }
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let (parsed, _new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let saved_prof = resolve_profile_by_id(&parsed, *profile_id)
                .map(|(_, p)| p)
                .unwrap_or_default();
            let catalog_spaces = build_catalog_spaces(host_id, *profile_id, &saved_prof);
            let folder_deltas: Vec<PlacementDeltaEntry> = ordered
                .iter()
                .enumerate()
                .map(|(idx, bid)| PlacementDeltaEntry {
                    target_host_id: *target_host_id,
                    bot_id: Some(*bid),
                    squad_id: Some(*squad_id),
                    placement: SpacePlacementKind::TeamFolder,
                    sort_order: (idx as i32) * 10,
                    collapsed_default: *collapsed_default,
                })
                .collect();
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: Some(*space_id),
                layout_revision: Some(new_rev),
                favorites: None,
                spaces: Some(catalog_spaces),
                changed: folder_deltas,
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let resp = SomadResponse::LayoutUpdated {
                profile_id: *profile_id,
                space_id: Some(*space_id),
                layout_revision: new_rev,
                issuer_host_id: host_id,
                policy_generation: new_gen,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "layout.reorder_team_folder",
                format!("profile={profile_id} space={space_id} rev={new_rev}"),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::UpdateBotPersona {
            command_id,
            profile_id,
            target_host_id: _,
            bot_id,
            display_name,
            avatar_cue,
            bio,
            expected_layout_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !policy.can_write_profile_layout(&actor, *profile_id) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "layout.update_bot_persona",
                    &format!(
                        "profile={profile_id} bot={bot_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    false,
                    "cross-profile layout mutation denied",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile layout mutation denied".to_owned(),
                ));
            }
            let Some(bot_slug) = policy.bots_by_id.get(&bot_id.as_uuid()).cloned() else {
                return Err((ErrorCode::NotFound, "bot not found".to_owned()));
            };
            let mut store = node.store.write().await;
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let (_pslug, prof) = ensure_mutable_profile(&mut candidate, *profile_id)?;
            check_layout_revision(*expected_layout_revision, prof.layout_revision)?;
            prof.layout_revision += 1;
            let new_rev = prof.layout_revision;
            let bot_cfg = candidate.bots.get_mut(&bot_slug).expect("bot present");
            if let Some(dn) = display_name {
                bot_cfg.display_name = Some(dn.clone());
            }
            let persona = bot_cfg
                .persona
                .get_or_insert_with(BotPersonaConfig::default);
            if let Some(ac) = avatar_cue {
                persona.avatar_cue = ac.clone();
            }
            if let Some(b) = bio {
                persona.bio = b.clone();
            }
            let (parsed, new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let saved = resolve_profile_by_id(&parsed, *profile_id)
                .expect("saved")
                .1;
            let favorites = build_favorites(&parsed, &new_pol, &actor, *profile_id, &saved);
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: None,
                layout_revision: Some(new_rev),
                favorites: Some(favorites),
                spaces: None,
                changed: vec![PlacementDeltaEntry {
                    target_host_id: host_id,
                    bot_id: Some(*bot_id),
                    squad_id: None,
                    placement: SpacePlacementKind::Standalone,
                    sort_order: 0,
                    collapsed_default: None,
                }],
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            let resp = SomadResponse::LayoutUpdated {
                profile_id: *profile_id,
                space_id: None,
                layout_revision: new_rev,
                issuer_host_id: host_id,
                policy_generation: new_gen,
            };
            let audit = make_pending_audit(
                new_gen,
                ctx,
                *command_id,
                "layout.updated",
                format!("profile={profile_id} rev={new_rev}"),
                true,
                "allowed",
            );
            if let Err(e) = store.record_command_with_audit(
                ctx.principal_uuid,
                *command_id,
                full_digest,
                resp.clone(),
                audit,
            ) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("command WAL write failed: {e}"),
                ));
            }
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::GetNodePanel {
            profile_id,
            target_host_id,
        } => {
            if !policy.profile_allows_host(Some(*profile_id), target_host_id.as_uuid()) {
                return Err((
                    ErrorCode::NotFound,
                    "host not allowed in profile".to_owned(),
                ));
            }
            let cfg = node.live_config.read().await.clone();
            let store = node.store.read().await;
            let daemon_name = DaemonName::parse(&cfg.host.name)
                .unwrap_or_else(|_| DaemonName::parse("local").expect("valid"));
            let bots: Vec<CatalogBotEntry> = policy
                .bots_by_slug
                .keys()
                .filter_map(|slug| bot_visible_catalog_entry(&cfg, &policy, &store, &actor, slug))
                .collect();
            let projects = store
                .state()
                .projects
                .values()
                .filter(|p| policy.can_view_project(p.workspace_id, p.project_id, &actor, &[actor]))
                .cloned()
                .collect();
            let tasks = store
                .state()
                .issues
                .values()
                .filter(|i| {
                    store.state().projects.get(&i.project_id).is_some_and(|p| {
                        policy.can_view_project(p.workspace_id, p.project_id, &actor, &[actor])
                    })
                })
                .cloned()
                .collect();
            let autopilots = store.state().autopilots.values().cloned().collect();
            drop(store);
            let mut all_vaults: Vec<String> = policy
                .vault_grants
                .iter()
                .flat_map(|(_, vs, _)| vs.iter().cloned())
                .collect();
            all_vaults.sort();
            all_vaults.dedup();
            let auth_ctx = AuthContext {
                actor,
                delegators: vec![actor],
                channel_viewers: [actor].into_iter().collect(),
                workspace_id: None,
                profile_id: Some(*profile_id),
                peer_ceiling: None,
                hops: 0,
                worker_depth: 0,
                workers_spawned: 0,
                active_handoff_ancestors: Vec::new(),
                policy_generation: policy.policy_generation,
            };
            let eff_vault_perms = evaluate_effective_vault_scope(&policy, &auth_ctx, &all_vaults);
            let assertion = node.signing_key.mint_assertion(
                host_id,
                Uuid::now_v7(),
                &auth_ctx,
                eff_vault_perms,
                Classification::Internal,
                30,
                None,
            );
            let vaults = match node.engram.vault_list(assertion).await {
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
                Err(_) => Vec::new(),
            };
            Ok((
                SomadResponse::NodePanel {
                    panel: NodePanelView {
                        profile_id: *profile_id,
                        target_host_id: *target_host_id,
                        daemon_name,
                        bots,
                        projects,
                        tasks,
                        autopilots,
                        vaults,
                        evaluated_epochs,
                    },
                },
                Vec::new(),
            ))
        }
        SomadRequest::GetBotAssignedTasks {
            profile_id,
            target_host_id,
            bot_id,
        } => {
            let cfg = node.live_config.read().await.clone();
            let Some(bot_slug) = policy.bots_by_id.get(&bot_id.as_uuid()) else {
                return Err((ErrorCode::NotFound, "bot not found".to_owned()));
            };
            let bcfg = cfg.bots.get(bot_slug);
            let bot_role = bcfg
                .map(|b| bot_role_wire(b.bot_role))
                .unwrap_or(BotRoleWire::Worker);
            let is_lead = bot_role == BotRoleWire::Lead;
            let store = node.store.read().await;
            let bk = bot_id.to_string();
            let lookup_issues = |ids: Option<&Vec<IssueId>>| {
                ids.map(|list| {
                    list.iter()
                        .filter_map(|id| store.state().issues.get(id).cloned())
                        .collect()
                })
                .unwrap_or_default()
            };
            Ok((
                SomadResponse::BotAssignedTasks {
                    tasks: BotAssignedTasksView {
                        profile_id: *profile_id,
                        target_host_id: *target_host_id,
                        bot_id: *bot_id,
                        bot_role,
                        direct_chat_allowed: bcfg.is_none_or(|b| b.direct_chat_allowed),
                        slots_disabled: is_lead,
                        max_waiting: if is_lead {
                            None
                        } else {
                            bcfg.and_then(|b| b.concurrency.and_then(|c| c.max_waiting))
                        },
                        max_in_progress: if is_lead {
                            None
                        } else {
                            bcfg.and_then(|b| b.concurrency.and_then(|c| c.max_in_progress))
                        },
                        capacity_revision: store.bot_capacity_revision(*bot_id),
                        waiting: lookup_issues(store.state().bot_waiting_queue.get(&bk)),
                        in_progress: lookup_issues(store.state().bot_in_progress_queue.get(&bk)),
                        up_next: lookup_issues(store.state().bot_up_next_queue.get(&bk)),
                        evaluated_epochs,
                    },
                },
                Vec::new(),
            ))
        }
        SomadRequest::SetBotConcurrencyLimits {
            command_id,
            profile_id,
            target_host_id,
            bot_id,
            max_waiting,
            max_in_progress,
            expected_capacity_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !is_human_owner(&policy, ctx, &actor) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "bots.set_concurrency_limits",
                    &format!("bot={bot_id}"),
                    false,
                    "set_bot_concurrency_limits requires human circle:owner",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "set_bot_concurrency_limits requires human circle:owner".to_owned(),
                ));
            }
            let Some(bot_slug) = policy.bots_by_id.get(&bot_id.as_uuid()).cloned() else {
                return Err((ErrorCode::NotFound, "bot not found".to_owned()));
            };
            let mut store = node.store.write().await;
            let current_rev = store.bot_capacity_revision(*bot_id);
            if *expected_capacity_revision != current_rev {
                return Err((
                    ErrorCode::RevisionConflict,
                    format!(
                        "expected capacity_revision {expected_capacity_revision}, actual is {current_rev}"
                    ),
                ));
            }
            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let bcfg = candidate.bots.get_mut(&bot_slug).expect("bot present");
            if bcfg.bot_role == BotRoleConfig::Lead {
                return Err((
                    ErrorCode::Malformed,
                    "lead bots cannot configure personal worker concurrency limits".to_owned(),
                ));
            }
            let prev_mw = bcfg.concurrency.and_then(|c| c.max_waiting);
            let prev_mip = bcfg.concurrency.and_then(|c| c.max_in_progress);
            let limits_changed = prev_mw != *max_waiting || prev_mip != *max_in_progress;
            bcfg.concurrency = Some(BotConcurrencyConfig {
                max_waiting: *max_waiting,
                max_in_progress: *max_in_progress,
            });
            let (_parsed, _new_pol, new_gen) = persist_config_change(node, candidate).await?;
            let new_rev = if limits_changed {
                current_rev + 1
            } else {
                current_rev
            };
            let resp = SomadResponse::BotConcurrencyUpdated {
                profile_id: *profile_id,
                target_host_id: *target_host_id,
                bot_id: *bot_id,
                max_waiting: *max_waiting,
                max_in_progress: *max_in_progress,
                capacity_revision: new_rev,
                policy_generation: new_gen,
            };
            let mut batch = Vec::new();
            if limits_changed {
                batch.push(crate::store::StoredEvent::BotCapacityRevisionSet {
                    bot_id: *bot_id,
                    capacity_revision: new_rev,
                });
            }
            batch.push(crate::store::StoredEvent::CommandRecorded {
                principal: ctx.principal_uuid,
                command_id: command_id.as_uuid(),
                request_digest: full_digest,
                response: resp.clone(),
            });
            batch.push(crate::store::StoredEvent::PendingAuditRecorded(
                make_pending_audit(
                    new_gen,
                    ctx,
                    *command_id,
                    "bot_concurrency.update",
                    format!(
                        "profile={profile_id} bot={bot_id} rev={new_rev} command_id={}",
                        command_id.as_uuid()
                    ),
                    true,
                    "allowed",
                ),
            ));
            if let Err(e) = store.append_atomic_batch(batch) {
                drop(store);
                rollback_config_change(node, prev_cfg, prev_policy).await;
                return Err((
                    ErrorCode::Internal,
                    format!("bot concurrency atomic WAL write failed: {e}"),
                ));
            }
            let evt = SomadEvent::CatalogUpdated {
                host_id,
                policy_generation: new_gen,
                issuer_host_id: Some(host_id),
                profile_id: Some(*profile_id),
                space_id: None,
                layout_revision: None,
                favorites: None,
                spaces: None,
                changed: vec![PlacementDeltaEntry {
                    target_host_id: *target_host_id,
                    bot_id: Some(*bot_id),
                    squad_id: None,
                    placement: SpacePlacementKind::Standalone,
                    sort_order: 0,
                    collapsed_default: None,
                }],
                host: None,
                bot: None,
                squad: None,
                vault: None,
            };
            store.push_catalog_broadcast(evt);
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::ListTeamAssignments {
            profile_id,
            target_host_id,
            squad_id,
            lead_bot_id,
        } => {
            let cfg = node.live_config.read().await.clone();
            let store = node.store.read().await;
            let visible_projects: BTreeSet<ProjectId> = store
                .state()
                .projects
                .values()
                .filter(|p| policy.can_view_project(p.workspace_id, p.project_id, &actor, &[actor]))
                .map(|p| p.project_id)
                .collect();
            let sq_rev = store.viewer_squad_intake_revision(
                *profile_id,
                *target_host_id,
                *squad_id,
                &visible_projects,
            );
            let intake_queue: Vec<SquadIntakeItem> = store
                .state()
                .squad_intake_items
                .iter()
                .filter(|i| {
                    i.profile_id == *profile_id
                        && i.target_host_id == *target_host_id
                        && i.squad_id == *squad_id
                        && i.project_id
                            .is_none_or(|pid| visible_projects.contains(&pid))
                })
                .cloned()
                .collect();
            let resolved_lead = (*lead_bot_id).or_else(|| {
                store
                    .state()
                    .squads
                    .get(squad_id)
                    .and_then(|sq| sq.leader_bot_id)
                    .filter(|lid| {
                        policy
                            .bots_by_id
                            .get(&lid.as_uuid())
                            .and_then(|s| policy.bots_by_slug.get(s))
                            .is_some_and(|b| b.contact == ContactVisibility::Public)
                    })
            });
            let intake_policy = resolved_lead
                .and_then(|lid| policy.bots_by_id.get(&lid.as_uuid()))
                .and_then(|slug| cfg.bots.get(slug))
                .and_then(|b| b.intake_policy)
                .map(intake_policy_wire)
                .unwrap_or(IntakePolicyWire::TriageOnly);
            let squad_issue_ids: BTreeSet<IssueId> =
                intake_queue.iter().filter_map(|i| i.issue_id).collect();
            let mut blocked = Vec::new();
            let mut waiting = Vec::new();
            let mut in_progress = Vec::new();
            let mut review = Vec::new();
            for issue in store.state().issues.values() {
                if !visible_projects.contains(&issue.project_id) {
                    continue;
                }
                if !squad_issue_ids.contains(&issue.issue_id) {
                    continue;
                }
                match issue.status.as_str() {
                    "blocked" => blocked.push(issue.clone()),
                    "waiting" | "todo" | "backlog" => waiting.push(issue.clone()),
                    "in_progress" => in_progress.push(issue.clone()),
                    "in_review" | "adversarial_review" => review.push(issue.clone()),
                    _ => {}
                }
            }
            Ok((
                SomadResponse::TeamAssignments {
                    assignments: TeamAssignmentsView {
                        profile_id: *profile_id,
                        target_host_id: *target_host_id,
                        squad_id: *squad_id,
                        lead_bot_id: resolved_lead,
                        intake_policy,
                        squad_intake_revision: sq_rev,
                        blocked,
                        waiting,
                        in_progress,
                        review,
                        intake_queue,
                        evaluated_epochs,
                    },
                },
                Vec::new(),
            ))
        }
        SomadRequest::GetBotInspectorSnapshot {
            profile_id,
            target_host_id,
            bot_id,
            selection_generation,
            selection,
        } => {
            let snapshot = build_bot_inspector_snapshot(
                node,
                ctx,
                *profile_id,
                *target_host_id,
                *bot_id,
                *selection_generation,
                selection.clone(),
            )
            .await?;
            Ok((SomadResponse::BotInspectorSnapshot { snapshot }, Vec::new()))
        }
        SomadRequest::RouteMainChatInput {
            command_id,
            profile_id,
            lead_bot_id,
            message_id,
            text,
            project_id,
            target_bot_id,
            expected_routing_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            let cfg = node.live_config.read().await.clone();
            let Some(lead_slug) = policy.bots_by_id.get(&lead_bot_id.as_uuid()).cloned() else {
                return Err((ErrorCode::NotFound, "lead bot not found".to_owned()));
            };
            let lead_cfg = cfg.bots.get(&lead_slug);
            let now = format_unix_secs(now_unix_secs());
            let mut store = node.store.write().await;
            let cur_rev = store.routing_revision(*profile_id, *lead_bot_id);
            if *expected_routing_revision != cur_rev {
                return Err((
                    ErrorCode::RevisionConflict,
                    format!(
                        "expected routing_revision {expected_routing_revision}, actual is {cur_rev}"
                    ),
                ));
            }
            let new_rev = cur_rev + 1;
            let clear_intent = is_clear_dispatch_intent(text);
            let mut batch: Vec<crate::store::StoredEvent> = Vec::new();
            let mut pending_issue_evt: Option<(ProjectId, synapse::somad::IssueRecord)> = None;
            let mut pending_workload_bot: Option<BotId> = None;
            let (internal_thread_id, project_label, intake_policy_applied, status, created_task_id) =
                if let Some(pid) = project_id {
                    let Some(proj) = store.state().projects.get(pid).cloned() else {
                        return Err((ErrorCode::NotFound, "project not found".to_owned()));
                    };
                    if !policy.can_view_project(proj.workspace_id, *pid, &actor, &[actor]) {
                        return Err((ErrorCode::Forbidden, "project access denied".to_owned()));
                    }
                    let eff_policy = if clear_intent {
                        resolve_project_intake_policy(&cfg, *pid, lead_cfg)
                    } else {
                        IntakePolicyWire::TriageOnly
                    };
                    let (sess, sess_evt) = prepare_internal_routing_session(
                        &store,
                        policy.host_id,
                        *profile_id,
                        *pid,
                        *lead_bot_id,
                        format!("Routing: {}", proj.name),
                    );
                    if let Some(se) = sess_evt {
                        batch.push(se);
                    }
                    let (st, tid) = if eff_policy == IntakePolicyWire::AutoDispatch
                        && let Some(target_bid) = target_bot_id
                    {
                        let Some(target_slug) = policy
                            .bots_by_id
                            .get(&target_bid.as_uuid())
                            .map(String::as_str)
                        else {
                            return Err((ErrorCode::NotFound, "target bot not found".to_owned()));
                        };
                        let is_lead = cfg
                            .bots
                            .get(target_slug)
                            .is_some_and(|b| b.bot_role == BotRoleConfig::Lead);
                        let title = text
                            .lines()
                            .next()
                            .unwrap_or("Routed task")
                            .chars()
                            .take(120)
                            .collect::<String>();
                        if is_lead {
                            let Some(squad_id) = store.state().squads.values().find_map(|sq| {
                                (sq.leader_bot_id == Some(*target_bid)).then_some(sq.squad_id)
                            }) else {
                                return Err((
                                    ErrorCode::Malformed,
                                    "lead bot cannot receive personal worker slot; assign via squad intake".to_owned(),
                                ));
                            };
                            let (issue, issue_evts) = prepare_new_issue_events(
                                &store,
                                *pid,
                                title.clone(),
                                text.clone(),
                                BTreeMap::new(),
                                ctx.principal_uuid,
                                synapse::ids::Sequence(store.state().high_water + 1),
                            )?;
                            batch.extend(issue_evts);
                            batch.push(crate::store::StoredEvent::SquadIntakeUpserted(
                                SquadIntakeItem {
                                    intake_id: Uuid::now_v7(),
                                    profile_id: *profile_id,
                                    target_host_id: host_id,
                                    squad_id,
                                    project_id: Some(*pid),
                                    issue_id: Some(issue.issue_id),
                                    title,
                                    status: "queued".to_owned(),
                                    revision: 1,
                                    created_at: Ok::<_, String>(now.clone()).unwrap_or_else(|_| {
                                        synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z")
                                            .expect("valid")
                                    }),
                                },
                            ));
                            pending_issue_evt = Some((*pid, issue.clone()));
                            (RoutingReceiptStatus::Dispatched, Some(issue.issue_id))
                        } else {
                            let mut props = BTreeMap::new();
                            props.insert("assignee_bot_id".to_owned(), target_bid.to_string());
                            props.insert("profile_id".to_owned(), profile_id.to_string());
                            props.insert("assignment_kind".to_owned(), "auto_dispatch".to_owned());
                            let (issue, issue_evts) = prepare_new_issue_events(
                                &store,
                                *pid,
                                title,
                                text.clone(),
                                props,
                                ctx.principal_uuid,
                                synapse::ids::Sequence(store.state().high_water + 1),
                            )?;
                            batch.extend(issue_evts);
                            batch.push(build_enqueue_bot_task_event(
                                &store,
                                &cfg,
                                target_slug,
                                *target_bid,
                                issue.issue_id,
                            ));
                            pending_issue_evt = Some((*pid, issue.clone()));
                            pending_workload_bot = Some(*target_bid);
                            (RoutingReceiptStatus::Dispatched, Some(issue.issue_id))
                        }
                    } else {
                        (RoutingReceiptStatus::Triaged, None)
                    };
                    (Some(sess.thread_id), Some(proj.name), eff_policy, st, tid)
                } else {
                    // Ambiguous / unresolved input stays pending_project with zero project context loaded.
                    (
                        None,
                        None,
                        IntakePolicyWire::TriageOnly,
                        RoutingReceiptStatus::PendingProject,
                        None,
                    )
                };
            let receipt = RoutingReceipt {
                receipt_id: Uuid::now_v7(),
                command_id: *command_id,
                profile_id: *profile_id,
                lead_bot_id: *lead_bot_id,
                message_id: *message_id,
                routing_revision: new_rev,
                session_kind: "internal_routing_thread".to_owned(),
                internal_thread_id,
                intake_policy_applied,
                project_id: *project_id,
                project_label,
                task_id: created_task_id,
                target_bot_id: *target_bot_id,
                status,
                created_at: Ok::<_, String>(now.clone()).unwrap_or_else(|_| {
                    synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z").expect("valid")
                }),
                updated_at: Ok::<_, String>(now.clone()).unwrap_or_else(|_| {
                    synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z").expect("valid")
                }),
            };
            let resp = SomadResponse::RoutingReceipt {
                receipt: receipt.clone(),
                evaluated_epochs,
            };
            batch.push(crate::store::StoredEvent::RoutingReceiptUpserted {
                receipt: receipt.clone(),
                routing_revision: new_rev,
                source_text: Some(text.clone()),
            });
            batch.push(crate::store::StoredEvent::CommandRecorded {
                principal: ctx.principal_uuid,
                command_id: command_id.as_uuid(),
                request_digest: full_digest,
                response: resp.clone(),
            });
            batch.push(crate::store::StoredEvent::PendingAuditRecorded(
                make_pending_audit(
                    policy.policy_generation,
                    ctx,
                    *command_id,
                    "routing.route_main_chat",
                    format!(
                        "profile={profile_id} lead={lead_bot_id} rev={new_rev} command_id={}",
                        command_id.as_uuid()
                    ),
                    true,
                    "allowed",
                ),
            ));
            let seq = store.append_atomic_batch(batch).map_err(|e| {
                (
                    ErrorCode::Internal,
                    format!("routing atomic WAL write failed: {e}"),
                )
            })?;
            if let Some((pid, issue)) = pending_issue_evt {
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: seq,
                    target_hint: crate::store::EventTargetHint::Project(pid),
                    event: SomadEvent::IssueUpdated {
                        issue: issue.clone(),
                    },
                    peer_tainted: false,
                    inbox_principal: None,
                });
                let inbox_item = synapse::somad::InboxItem {
                    issue_id: issue.issue_id,
                    issue_key: issue.key,
                    title: issue.title,
                    unread: true,
                    archived: false,
                    subscribed: true,
                    snoozed_until: None,
                    latest_sequence: seq,
                };
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: seq,
                    target_hint: crate::store::EventTargetHint::Inbox,
                    event: SomadEvent::InboxUpdated { item: inbox_item },
                    peer_tainted: false,
                    inbox_principal: Some(ctx.principal_uuid),
                });
            }
            if let Some(bid) = pending_workload_bot {
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: seq,
                    target_hint: crate::store::EventTargetHint::Catalog,
                    event: SomadEvent::CatalogUpdated {
                        host_id: HostId::from_uuid(Uuid::nil()),
                        policy_generation: 0,
                        issuer_host_id: None,
                        profile_id: None,
                        space_id: None,
                        layout_revision: None,
                        favorites: None,
                        spaces: None,
                        changed: vec![PlacementDeltaEntry {
                            target_host_id: HostId::from_uuid(Uuid::nil()),
                            bot_id: Some(bid),
                            squad_id: None,
                            placement: SpacePlacementKind::Standalone,
                            sort_order: 0,
                            collapsed_default: None,
                        }],
                        host: None,
                        bot: None,
                        squad: None,
                        vault: None,
                    },
                    peer_tainted: false,
                    inbox_principal: None,
                });
            }
            store.record_broadcast(crate::store::BroadcastEvent {
                sequence: seq,
                target_hint: crate::store::EventTargetHint::BotInspector(receipt.lead_bot_id),
                event: SomadEvent::RoutingReceiptUpdated { receipt },
                peer_tainted: false,
                inbox_principal: None,
            });
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::RerouteRoutingReceipt {
            command_id,
            profile_id,
            receipt_id,
            project_id,
            target_bot_id,
            expected_routing_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            let now = format_unix_secs(now_unix_secs());
            let mut store = node.store.write().await;
            let Some(mut old_receipt) = store.state().routing_receipts.get(receipt_id).cloned()
            else {
                return Err((ErrorCode::NotFound, "routing receipt not found".to_owned()));
            };
            if old_receipt.profile_id != *profile_id {
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile reroute denied".to_owned(),
                ));
            }
            let cur_rev = store.routing_revision(*profile_id, old_receipt.lead_bot_id);
            if *expected_routing_revision != cur_rev {
                return Err((
                    ErrorCode::RevisionConflict,
                    format!(
                        "expected routing_revision {expected_routing_revision}, actual is {cur_rev}"
                    ),
                ));
            }
            let cfg = node.live_config.read().await.clone();
            let lead_cfg = policy
                .bots_by_id
                .get(&old_receipt.lead_bot_id.as_uuid())
                .and_then(|slug| cfg.bots.get(slug));
            let orig_text = store
                .state()
                .routing_source_texts
                .get(&old_receipt.message_id.as_uuid())
                .cloned();
            let clear_intent = orig_text.as_deref().is_none_or(is_clear_dispatch_intent);
            let new_rev = cur_rev + 1;
            let mut batch: Vec<crate::store::StoredEvent> = Vec::new();
            let mut pending_issue_evt: Option<(ProjectId, synapse::somad::IssueRecord)> = None;
            let mut pending_workload_bot: Option<BotId> = None;
            let (internal_thread_id, project_label, eff_policy, status, created_task_id) =
                if let Some(pid) = project_id {
                    let Some(proj) = store.state().projects.get(pid).cloned() else {
                        return Err((ErrorCode::NotFound, "project not found".to_owned()));
                    };
                    if !policy.can_view_project(proj.workspace_id, *pid, &actor, &[actor]) {
                        return Err((ErrorCode::Forbidden, "project access denied".to_owned()));
                    }
                    let eff_policy = if clear_intent {
                        resolve_project_intake_policy(&cfg, *pid, lead_cfg)
                    } else {
                        IntakePolicyWire::TriageOnly
                    };
                    let (sess, sess_evt) = prepare_internal_routing_session(
                        &store,
                        policy.host_id,
                        *profile_id,
                        *pid,
                        old_receipt.lead_bot_id,
                        format!("Routing: {}", proj.name),
                    );
                    if let Some(se) = sess_evt {
                        batch.push(se);
                    }
                    let (st, tid) = if eff_policy == IntakePolicyWire::AutoDispatch
                        && let Some(target_bid) = target_bot_id
                    {
                        let Some(target_slug) = policy
                            .bots_by_id
                            .get(&target_bid.as_uuid())
                            .map(String::as_str)
                        else {
                            return Err((ErrorCode::NotFound, "target bot not found".to_owned()));
                        };
                        let is_lead = cfg
                            .bots
                            .get(target_slug)
                            .is_some_and(|b| b.bot_role == BotRoleConfig::Lead);
                        let desc = orig_text
                            .clone()
                            .unwrap_or_else(|| "Rerouted from Lead Main chat".to_owned());
                        let title = orig_text
                            .as_deref()
                            .and_then(|t| t.lines().next())
                            .map(|l| l.chars().take(120).collect::<String>())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| format!("Rerouted: {}", proj.name));
                        if is_lead {
                            let Some(squad_id) = store.state().squads.values().find_map(|sq| {
                                (sq.leader_bot_id == Some(*target_bid)).then_some(sq.squad_id)
                            }) else {
                                return Err((
                                    ErrorCode::Malformed,
                                    "lead bot cannot receive personal worker slot; assign via squad intake".to_owned(),
                                ));
                            };
                            let (issue, issue_evts) = prepare_new_issue_events(
                                &store,
                                *pid,
                                title.clone(),
                                desc,
                                BTreeMap::new(),
                                ctx.principal_uuid,
                                synapse::ids::Sequence(store.state().high_water + 2),
                            )?;
                            batch.extend(issue_evts);
                            batch.push(crate::store::StoredEvent::SquadIntakeUpserted(
                                SquadIntakeItem {
                                    intake_id: Uuid::now_v7(),
                                    profile_id: *profile_id,
                                    target_host_id: host_id,
                                    squad_id,
                                    project_id: Some(*pid),
                                    issue_id: Some(issue.issue_id),
                                    title,
                                    status: "queued".to_owned(),
                                    revision: 1,
                                    created_at: Ok::<_, String>(now.clone()).unwrap_or_else(|_| {
                                        synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z")
                                            .expect("valid")
                                    }),
                                },
                            ));
                            pending_issue_evt = Some((*pid, issue.clone()));
                            (RoutingReceiptStatus::Dispatched, Some(issue.issue_id))
                        } else {
                            let mut props = BTreeMap::new();
                            props.insert("assignee_bot_id".to_owned(), target_bid.to_string());
                            props.insert("profile_id".to_owned(), profile_id.to_string());
                            props.insert("assignment_kind".to_owned(), "auto_dispatch".to_owned());
                            let (issue, issue_evts) = prepare_new_issue_events(
                                &store,
                                *pid,
                                title,
                                desc,
                                props,
                                ctx.principal_uuid,
                                synapse::ids::Sequence(store.state().high_water + 2),
                            )?;
                            batch.extend(issue_evts);
                            batch.push(build_enqueue_bot_task_event(
                                &store,
                                &cfg,
                                target_slug,
                                *target_bid,
                                issue.issue_id,
                            ));
                            pending_issue_evt = Some((*pid, issue.clone()));
                            pending_workload_bot = Some(*target_bid);
                            (RoutingReceiptStatus::Dispatched, Some(issue.issue_id))
                        }
                    } else {
                        (RoutingReceiptStatus::Triaged, None)
                    };
                    (Some(sess.thread_id), Some(proj.name), eff_policy, st, tid)
                } else {
                    (
                        None,
                        None,
                        IntakePolicyWire::TriageOnly,
                        RoutingReceiptStatus::PendingProject,
                        None,
                    )
                };
            let ts = Ok::<_, String>(now.clone()).unwrap_or_else(|_| {
                synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z").expect("valid")
            });
            old_receipt.status = RoutingReceiptStatus::Superseded;
            old_receipt.updated_at = ts.clone();
            batch.push(crate::store::StoredEvent::RoutingReceiptUpserted {
                receipt: old_receipt.clone(),
                routing_revision: new_rev,
                source_text: None,
            });

            let new_receipt = RoutingReceipt {
                receipt_id: Uuid::now_v7(),
                command_id: *command_id,
                profile_id: *profile_id,
                lead_bot_id: old_receipt.lead_bot_id,
                message_id: old_receipt.message_id,
                routing_revision: new_rev,
                session_kind: "internal_routing_thread".to_owned(),
                internal_thread_id,
                intake_policy_applied: eff_policy,
                project_id: *project_id,
                project_label,
                task_id: created_task_id,
                target_bot_id: *target_bot_id,
                status,
                created_at: ts.clone(),
                updated_at: ts,
            };
            let resp = SomadResponse::RoutingReceipt {
                receipt: new_receipt.clone(),
                evaluated_epochs,
            };
            batch.push(crate::store::StoredEvent::RoutingReceiptUpserted {
                receipt: new_receipt.clone(),
                routing_revision: new_rev,
                source_text: None,
            });
            batch.push(crate::store::StoredEvent::CommandRecorded {
                principal: ctx.principal_uuid,
                command_id: command_id.as_uuid(),
                request_digest: full_digest,
                response: resp.clone(),
            });
            batch.push(crate::store::StoredEvent::PendingAuditRecorded(
                make_pending_audit(
                    policy.policy_generation,
                    ctx,
                    *command_id,
                    "routing.reroute",
                    format!(
                        "profile={profile_id} receipt={receipt_id} rev={new_rev} command_id={}",
                        command_id.as_uuid()
                    ),
                    true,
                    "allowed",
                ),
            ));
            let seq = store.append_atomic_batch_with_span(batch, 2).map_err(|e| {
                (
                    ErrorCode::Internal,
                    format!("reroute atomic WAL write failed: {e}"),
                )
            })?;
            let next_seq = synapse::ids::Sequence(seq.0 + 1);
            // Record superseded receipt at `seq` before all `next_seq` events so
            // `retained_events` remains strictly grouped in ascending sequence order.
            store.record_broadcast(crate::store::BroadcastEvent {
                sequence: seq,
                target_hint: crate::store::EventTargetHint::BotInspector(old_receipt.lead_bot_id),
                event: SomadEvent::RoutingReceiptUpdated {
                    receipt: old_receipt,
                },
                peer_tainted: false,
                inbox_principal: None,
            });
            if let Some((pid, issue)) = pending_issue_evt {
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: next_seq,
                    target_hint: crate::store::EventTargetHint::Project(pid),
                    event: SomadEvent::IssueUpdated {
                        issue: issue.clone(),
                    },
                    peer_tainted: false,
                    inbox_principal: None,
                });
                let inbox_item = synapse::somad::InboxItem {
                    issue_id: issue.issue_id,
                    issue_key: issue.key,
                    title: issue.title,
                    unread: true,
                    archived: false,
                    subscribed: true,
                    snoozed_until: None,
                    latest_sequence: next_seq,
                };
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: next_seq,
                    target_hint: crate::store::EventTargetHint::Inbox,
                    event: SomadEvent::InboxUpdated { item: inbox_item },
                    peer_tainted: false,
                    inbox_principal: Some(ctx.principal_uuid),
                });
            }
            if let Some(bid) = pending_workload_bot {
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: next_seq,
                    target_hint: crate::store::EventTargetHint::Catalog,
                    event: SomadEvent::CatalogUpdated {
                        host_id: HostId::from_uuid(Uuid::nil()),
                        policy_generation: 0,
                        issuer_host_id: None,
                        profile_id: None,
                        space_id: None,
                        layout_revision: None,
                        favorites: None,
                        spaces: None,
                        changed: vec![PlacementDeltaEntry {
                            target_host_id: HostId::from_uuid(Uuid::nil()),
                            bot_id: Some(bid),
                            squad_id: None,
                            placement: SpacePlacementKind::Standalone,
                            sort_order: 0,
                            collapsed_default: None,
                        }],
                        host: None,
                        bot: None,
                        squad: None,
                        vault: None,
                    },
                    peer_tainted: false,
                    inbox_principal: None,
                });
            }
            store.record_broadcast(crate::store::BroadcastEvent {
                sequence: next_seq,
                target_hint: crate::store::EventTargetHint::BotInspector(new_receipt.lead_bot_id),
                event: SomadEvent::RoutingReceiptUpdated {
                    receipt: new_receipt,
                },
                peer_tainted: false,
                inbox_principal: None,
            });
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::InspectRoutingReceipt {
            profile_id,
            receipt_id,
        } => {
            let store = node.store.read().await;
            let Some(receipt) = store.state().routing_receipts.get(receipt_id).cloned() else {
                return Err((ErrorCode::NotFound, "routing receipt not found".to_owned()));
            };
            if receipt.profile_id != *profile_id {
                return Err((
                    ErrorCode::Forbidden,
                    "cross-profile receipt access denied".to_owned(),
                ));
            }
            if let Some(pid) = receipt.project_id
                && let Some(proj) = store.state().projects.get(&pid)
                && !policy.can_view_project(proj.workspace_id, pid, &actor, &[actor])
            {
                return Err((ErrorCode::Forbidden, "project access denied".to_owned()));
            }
            Ok((
                SomadResponse::RoutingReceipt {
                    receipt,
                    evaluated_epochs,
                },
                Vec::new(),
            ))
        }
        SomadRequest::GetBotConfig {
            profile_id,
            target_host_id,
            bot_id,
        } => {
            let cfg = node.live_config.read().await.clone();
            let Some(bot_slug) = policy.bots_by_id.get(&bot_id.as_uuid()).cloned() else {
                return Err((ErrorCode::NotFound, "bot not found".to_owned()));
            };
            let Some(bcfg) = cfg.bots.get(&bot_slug) else {
                return Err((ErrorCode::NotFound, "bot not found".to_owned()));
            };
            let soul_path = resolve_bot_soul_path(node, bcfg, &bot_slug);
            let (soul_markdown, soul_revision) =
                reconcile_soul_document(node, *bot_id, &soul_path).await?;
            let store = node.store.read().await;
            let active_schedules = store
                .state()
                .autopilots
                .values()
                .filter(|a| a.target_bot_id == *bot_id && a.enabled)
                .cloned()
                .collect();
            let capacity_revision = store.bot_capacity_revision(*bot_id);
            let role = bot_role_wire(bcfg.bot_role);
            Ok((
                SomadResponse::BotConfig {
                    config: BotConfigView {
                        profile_id: *profile_id,
                        target_host_id: *target_host_id,
                        bot_id: *bot_id,
                        slug: synapse::ids::AgentSlug::parse(&bot_slug).unwrap_or_else(|_| {
                            synapse::ids::AgentSlug::parse("bot").expect("valid")
                        }),
                        display_name: bcfg
                            .display_name
                            .clone()
                            .unwrap_or_else(|| bot_slug.clone()),
                        bot_role: role,
                        direct_chat_allowed: bcfg.direct_chat_allowed,
                        intake_policy: bcfg.intake_policy.map(intake_policy_wire),
                        avatar_cue: bcfg.persona.as_ref().and_then(|p| p.avatar_cue.clone()),
                        bio: bcfg.persona.as_ref().and_then(|p| p.bio.clone()),
                        soul_markdown,
                        soul_revision,
                        max_waiting: if role == BotRoleWire::Lead {
                            None
                        } else {
                            bcfg.concurrency.and_then(|c| c.max_waiting)
                        },
                        max_in_progress: if role == BotRoleWire::Lead {
                            None
                        } else {
                            bcfg.concurrency.and_then(|c| c.max_in_progress)
                        },
                        capacity_revision,
                        vaults: Vec::new(),
                        active_schedules,
                        delegation_graph: build_delegation_graph(&policy, &actor, &bot_slug),
                        policy_generation: policy.policy_generation,
                        evaluated_epochs,
                    },
                },
                Vec::new(),
            ))
        }
        SomadRequest::UpdateBotConfig {
            command_id,
            profile_id,
            target_host_id,
            bot_id,
            soul_markdown,
            expected_soul_revision,
            max_waiting,
            clear_max_waiting,
            max_in_progress,
            clear_max_in_progress,
            expected_capacity_revision,
            intake_policy,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !is_human_owner(&policy, ctx, &actor) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "bot_config.update",
                    &format!(
                        "profile={profile_id} target_host_id={target_host_id} bot={bot_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    false,
                    "update_bot_config requires human circle:owner",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "update_bot_config requires human circle:owner".to_owned(),
                ));
            }
            if (*clear_max_waiting && max_waiting.is_some())
                || (*clear_max_in_progress && max_in_progress.is_some())
            {
                return Err((
                    ErrorCode::Malformed,
                    "contradictory clear_max_* flag and value in UpdateBotConfig".to_owned(),
                ));
            }
            let Some(bot_slug) = policy.bots_by_id.get(&bot_id.as_uuid()).cloned() else {
                return Err((ErrorCode::NotFound, "bot not found".to_owned()));
            };

            // Validate ALL preconditions before mutating WAL or disk (Finding #4).
            let existing_soul_path = {
                let live_cfg = node.live_config.read().await;
                let Some(b) = live_cfg.bots.get(&bot_slug) else {
                    return Err((ErrorCode::NotFound, "bot not found".to_owned()));
                };
                resolve_bot_soul_path(node, b, &bot_slug)
            };
            let mut store = node.store.write().await;
            let (_, cur_soul_rev, verified_soul_bytes) =
                reconcile_soul_document_locked(&mut store, *bot_id, &existing_soul_path)?;
            let cur_cap_rev = store.bot_capacity_revision(*bot_id);
            if soul_markdown.is_some() {
                let Some(exp) = expected_soul_revision else {
                    return Err((
                        ErrorCode::Malformed,
                        "expected_soul_revision is required when updating soul_markdown".to_owned(),
                    ));
                };
                if *exp != cur_soul_rev {
                    return Err((
                        ErrorCode::RevisionConflict,
                        format!("expected soul_revision {exp}, actual is {cur_soul_rev}"),
                    ));
                }
            }
            let touches_concurrency = max_waiting.is_some()
                || *clear_max_waiting
                || max_in_progress.is_some()
                || *clear_max_in_progress;

            let prev_cfg = node.live_config.read().await.clone();
            let prev_policy = node.policy.read().await.clone();
            let mut candidate = prev_cfg.clone();
            let bcfg = candidate.bots.get_mut(&bot_slug).expect("bot present");
            let mut limits_changed = false;
            if touches_concurrency {
                if bcfg.bot_role == BotRoleConfig::Lead {
                    return Err((
                        ErrorCode::Malformed,
                        "lead bots cannot configure personal worker concurrency limits".to_owned(),
                    ));
                }
                let Some(exp) = expected_capacity_revision else {
                    return Err((
                        ErrorCode::Malformed,
                        "expected_capacity_revision is required when updating concurrency limits"
                            .to_owned(),
                    ));
                };
                if *exp != cur_cap_rev {
                    return Err((
                        ErrorCode::RevisionConflict,
                        format!("expected capacity_revision {exp}, actual is {cur_cap_rev}"),
                    ));
                }
                let prev_mw = bcfg.concurrency.and_then(|c| c.max_waiting);
                let prev_mip = bcfg.concurrency.and_then(|c| c.max_in_progress);
                let conc = bcfg
                    .concurrency
                    .get_or_insert_with(BotConcurrencyConfig::default);
                if *clear_max_waiting {
                    conc.max_waiting = None;
                } else if let Some(mw) = max_waiting {
                    conc.max_waiting = Some(*mw);
                }
                if *clear_max_in_progress {
                    conc.max_in_progress = None;
                } else if let Some(mp) = max_in_progress {
                    conc.max_in_progress = Some(*mp);
                }
                limits_changed = prev_mw != conc.max_waiting || prev_mip != conc.max_in_progress;
            }
            if let Some(ip) = intake_policy {
                bcfg.intake_policy = Some(intake_policy_cfg(*ip));
            }
            let soul_path = existing_soul_path;
            let prev_soul_bytes: Option<Vec<u8>> = if soul_markdown.is_some() {
                verified_soul_bytes
            } else {
                None
            };
            let soul_write = soul_markdown.as_deref().map(|md| SoulWrite {
                path: soul_path.as_path(),
                new_bytes: md.as_bytes(),
                expected_prev_bytes: prev_soul_bytes.as_deref(),
            });
            let (parsed, new_pol, new_gen) =
                persist_config_change_with_soul(node, candidate, soul_write).await?;

            let (new_soul_md, new_soul_rev) = if let Some(md) = soul_markdown {
                (md.clone(), cur_soul_rev + 1)
            } else {
                store
                    .state()
                    .soul_documents
                    .get(&bot_id.to_string())
                    .cloned()
                    .unwrap_or_default()
            };
            let capacity_revision = if limits_changed {
                cur_cap_rev + 1
            } else {
                cur_cap_rev
            };
            let saved = parsed.bots.get(&bot_slug).expect("saved");
            let role = bot_role_wire(saved.bot_role);
            let mut epochs = BTreeMap::new();
            epochs.insert(host_id, new_gen);
            let resp = SomadResponse::BotConfig {
                config: BotConfigView {
                    profile_id: *profile_id,
                    target_host_id: *target_host_id,
                    bot_id: *bot_id,
                    slug: synapse::ids::AgentSlug::parse(&bot_slug)
                        .unwrap_or_else(|_| synapse::ids::AgentSlug::parse("bot").expect("valid")),
                    display_name: saved
                        .display_name
                        .clone()
                        .unwrap_or_else(|| bot_slug.clone()),
                    bot_role: role,
                    direct_chat_allowed: saved.direct_chat_allowed,
                    intake_policy: saved.intake_policy.map(intake_policy_wire),
                    avatar_cue: saved.persona.as_ref().and_then(|p| p.avatar_cue.clone()),
                    bio: saved.persona.as_ref().and_then(|p| p.bio.clone()),
                    soul_markdown: new_soul_md,
                    soul_revision: new_soul_rev,
                    max_waiting: if role == BotRoleWire::Lead {
                        None
                    } else {
                        saved.concurrency.and_then(|c| c.max_waiting)
                    },
                    max_in_progress: if role == BotRoleWire::Lead {
                        None
                    } else {
                        saved.concurrency.and_then(|c| c.max_in_progress)
                    },
                    capacity_revision,
                    vaults: Vec::new(),
                    active_schedules: Vec::new(),
                    delegation_graph: build_delegation_graph(&new_pol, &actor, &bot_slug),
                    policy_generation: new_gen,
                    evaluated_epochs: epochs,
                },
            };
            let mut batch: Vec<crate::store::StoredEvent> = Vec::new();
            if let Some(md) = soul_markdown {
                batch.push(crate::store::StoredEvent::SoulDocumentUpdated {
                    bot_id: *bot_id,
                    markdown: md.clone(),
                    revision: new_soul_rev,
                });
            }
            if limits_changed {
                batch.push(crate::store::StoredEvent::BotCapacityRevisionSet {
                    bot_id: *bot_id,
                    capacity_revision,
                });
            }
            batch.push(crate::store::StoredEvent::CommandRecorded {
                principal: ctx.principal_uuid,
                command_id: command_id.as_uuid(),
                request_digest: full_digest,
                response: resp.clone(),
            });
            batch.push(crate::store::StoredEvent::PendingAuditRecorded(
                make_pending_audit(
                    new_gen,
                    ctx,
                    *command_id,
                    "bot_config.update",
                    format!(
                        "profile={profile_id} bot={bot_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    true,
                    "allowed",
                ),
            ));
            let seq = match store.append_atomic_batch(batch) {
                Ok(s) => s,
                Err(e) => {
                    drop(store);
                    if soul_markdown.is_some() {
                        match prev_soul_bytes {
                            Some(bytes) => {
                                let _ = write_private_atomic(&soul_path, &bytes);
                            }
                            None => {
                                let _ = std::fs::remove_file(&soul_path);
                            }
                        }
                    }
                    rollback_config_change(node, prev_cfg, prev_policy).await;
                    return Err((
                        ErrorCode::Internal,
                        format!("bot config atomic WAL write failed: {e}"),
                    ));
                }
            };
            if limits_changed {
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: seq,
                    target_hint: crate::store::EventTargetHint::Catalog,
                    event: SomadEvent::CatalogUpdated {
                        host_id,
                        policy_generation: new_gen,
                        issuer_host_id: Some(host_id),
                        profile_id: Some(*profile_id),
                        space_id: None,
                        layout_revision: None,
                        favorites: None,
                        spaces: None,
                        changed: vec![PlacementDeltaEntry {
                            target_host_id: *target_host_id,
                            bot_id: Some(*bot_id),
                            squad_id: None,
                            placement: SpacePlacementKind::Standalone,
                            sort_order: 0,
                            collapsed_default: None,
                        }],
                        host: None,
                        bot: None,
                        squad: None,
                        vault: None,
                    },
                    peer_tainted: false,
                    inbox_principal: None,
                });
            }
            for b in store.drain_broadcasts() {
                let _ = node.events_tx.send(b);
            }
            drop(store);
            flush_pending_audits(node).await;
            Ok((resp, Vec::new()))
        }
        SomadRequest::AssignTaskToSlot {
            command_id,
            profile_id,
            target_host_id,
            issue_id,
            target_bot_id,
            squad_id,
            target_section,
            expected_capacity_revision,
            expected_intake_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            let cfg = node.live_config.read().await.clone();
            // Dispatch authority check: profile_layout:write alone grants ZERO dispatch authority (`PS-10`).
            if let Some(bid) = target_bot_id {
                let Some(bot_slug) = policy.bots_by_id.get(&bid.as_uuid()) else {
                    return Err((ErrorCode::NotFound, "target bot not found".to_owned()));
                };
                if policy.grant_tier(&actor, bot_slug) < crate::config::BotCapTier::Act {
                    audit_profiles_spaces(
                        node,
                        policy.policy_generation,
                        ctx,
                        "dispatch.assign_task_to_slot",
                        &format!("profile={profile_id} bot={bot_slug} issue={issue_id}"),
                        false,
                        "caller lacks Act dispatch authority",
                    )
                    .await;
                    return Err((
                        ErrorCode::Forbidden,
                        "caller lacks task dispatch authority".to_owned(),
                    ));
                }
            } else if !is_human_owner(&policy, ctx, &actor) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "dispatch.assign_squad_intake",
                    &format!(
                        "profile={profile_id} target_host_id={target_host_id} issue={issue_id} command_id={}",
                        command_id.as_uuid()
                    ),
                    false,
                    "caller lacks squad dispatch authority",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "caller lacks squad dispatch authority".to_owned(),
                ));
            }

            let target_role = target_bot_id
                .and_then(|bid| policy.bots_by_id.get(&bid.as_uuid()))
                .and_then(|slug| cfg.bots.get(slug))
                .map(|b| bot_role_wire(b.bot_role));

            match target_section {
                SlotTargetSection::SquadIntake => {
                    if target_role == Some(BotRoleWire::Worker) {
                        return Err((
                            ErrorCode::Malformed,
                            "worker bots do not have a squad_intake queue".to_owned(),
                        ));
                    }
                    let mut store = node.store.write().await;
                    let resolved_squad = (*squad_id).or_else(|| {
                        store.state().squads.values().find_map(|sq| {
                            if target_bot_id.is_some() && sq.leader_bot_id == *target_bot_id {
                                Some(sq.squad_id)
                            } else {
                                None
                            }
                        })
                    });
                    let Some(sq_id) = resolved_squad else {
                        return Err((
                            ErrorCode::Malformed,
                            "squad_intake requires a squad_id or lead bot leading a squad"
                                .to_owned(),
                        ));
                    };
                    if !store.state().squads.contains_key(&sq_id) {
                        return Err((ErrorCode::NotFound, "squad not found".to_owned()));
                    }
                    let Some(issue) = store.state().issues.get(issue_id).cloned() else {
                        return Err((ErrorCode::NotFound, "issue not found".to_owned()));
                    };
                    if let Some(proj) = store.state().projects.get(&issue.project_id)
                        && !policy.can_view_project(
                            proj.workspace_id,
                            proj.project_id,
                            &actor,
                            &[actor],
                        )
                    {
                        return Err((ErrorCode::Forbidden, "project access denied".to_owned()));
                    }
                    let visible_projects: BTreeSet<ProjectId> = store
                        .state()
                        .projects
                        .values()
                        .filter(|p| {
                            policy.can_view_project(p.workspace_id, p.project_id, &actor, &[actor])
                        })
                        .map(|p| p.project_id)
                        .collect();
                    let cur_rev = store.viewer_squad_intake_revision(
                        *profile_id,
                        *target_host_id,
                        sq_id,
                        &visible_projects,
                    );
                    let Some(exp) = expected_intake_revision else {
                        return Err((
                            ErrorCode::Malformed,
                            "expected_intake_revision is required for squad_intake".to_owned(),
                        ));
                    };
                    if *exp != cur_rev {
                        return Err((
                            ErrorCode::RevisionConflict,
                            format!("expected intake_revision {exp}, actual is {cur_rev}"),
                        ));
                    }
                    let intake_id = Uuid::now_v7();
                    let now = format_unix_secs(now_unix_secs());
                    let item = SquadIntakeItem {
                        intake_id,
                        profile_id: *profile_id,
                        target_host_id: *target_host_id,
                        squad_id: sq_id,
                        project_id: Some(issue.project_id),
                        issue_id: Some(*issue_id),
                        title: issue.title.clone(),
                        status: "queued".to_owned(),
                        // Each newly queued intake item contributes +1 to every viewer's visible sum (`PS-17`).
                        revision: 1,
                        created_at: Ok::<_, String>(now.clone()).unwrap_or_else(|_| {
                            synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z").expect("valid")
                        }),
                    };
                    let resp = SomadResponse::SlotAssigned {
                        profile_id: *profile_id,
                        target_host_id: *target_host_id,
                        issue_id: *issue_id,
                        outcome: SlotAssignOutcome::SquadIntakeQueued,
                        run_id: None,
                        capacity_revision: None,
                        squad_intake_revision: Some(cur_rev + 1),
                        intake_id: Some(intake_id),
                    };
                    let audit = make_pending_audit(
                        policy.policy_generation,
                        ctx,
                        *command_id,
                        "dispatch.assign_squad_intake",
                        format!(
                            "profile={profile_id} issue={issue_id} squad={sq_id} command_id={}",
                            command_id.as_uuid()
                        ),
                        true,
                        "allowed",
                    );
                    store
                        .commit_squad_intake_with_command(
                            item,
                            ctx.principal_uuid,
                            *command_id,
                            full_digest,
                            resp.clone(),
                            audit,
                        )
                        .map_err(|e| {
                            (
                                ErrorCode::Internal,
                                format!("squad intake WAL write failed: {e}"),
                            )
                        })?;
                    for b in store.drain_broadcasts() {
                        let _ = node.events_tx.send(b);
                    }
                    drop(store);
                    flush_pending_audits(node).await;
                    Ok((resp, Vec::new()))
                }
                SlotTargetSection::Waiting | SlotTargetSection::InProgress => {
                    let Some(bid) = target_bot_id else {
                        return Err((
                            ErrorCode::Malformed,
                            "worker slot requires target_bot_id".to_owned(),
                        ));
                    };
                    if target_role == Some(BotRoleWire::Lead) {
                        return Err((
                            ErrorCode::Malformed,
                            "lead bots expose zero personal worker execution slots".to_owned(),
                        ));
                    }
                    let bot_slug = policy.bots_by_id.get(&bid.as_uuid()).expect("checked");
                    let conc = cfg.bots.get(bot_slug).and_then(|b| b.concurrency);
                    let mut store = node.store.write().await;
                    let cap_rev = store.bot_capacity_revision(*bid);
                    let Some(exp) = expected_capacity_revision else {
                        return Err((
                            ErrorCode::Malformed,
                            "expected_capacity_revision is required for worker slots".to_owned(),
                        ));
                    };
                    if *exp != cap_rev {
                        return Err((
                            ErrorCode::RevisionConflict,
                            format!("expected capacity_revision {exp}, actual is {cap_rev}"),
                        ));
                    }
                    let bk = bid.to_string();
                    let mut waiting = store
                        .state()
                        .bot_waiting_queue
                        .get(&bk)
                        .cloned()
                        .unwrap_or_default();
                    let mut in_progress = store
                        .state()
                        .bot_in_progress_queue
                        .get(&bk)
                        .cloned()
                        .unwrap_or_default();
                    let mut up_next = store
                        .state()
                        .bot_up_next_queue
                        .get(&bk)
                        .cloned()
                        .unwrap_or_default();

                    let issue_has_active_run = store.state().runs.values().any(|r| {
                        r.issue_id == *issue_id
                            && matches!(
                                r.state,
                                synapse::somad::RunState::Queued
                                    | synapse::somad::RunState::Running
                            )
                    });
                    if matches!(
                        target_section,
                        SlotTargetSection::InProgress | SlotTargetSection::Waiting
                    ) && (issue_has_active_run || in_progress.contains(issue_id))
                    {
                        return Err((
                            ErrorCode::RevisionConflict,
                            "issue already has an active run".to_owned(),
                        ));
                    }

                    waiting.retain(|id| id != issue_id);
                    in_progress.retain(|id| id != issue_id);
                    up_next.retain(|id| id != issue_id);

                    let mut batch: Vec<crate::store::StoredEvent> = Vec::new();
                    let mut evicted_bots: Vec<BotId> = Vec::new();
                    let other_keys: Vec<String> = store
                        .state()
                        .bot_waiting_queue
                        .keys()
                        .chain(store.state().bot_in_progress_queue.keys())
                        .chain(store.state().bot_up_next_queue.keys())
                        .filter(|k| k.as_str() != bk.as_str())
                        .cloned()
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    for other_k in other_keys {
                        let mut ow = store
                            .state()
                            .bot_waiting_queue
                            .get(&other_k)
                            .cloned()
                            .unwrap_or_default();
                        let mut oip = store
                            .state()
                            .bot_in_progress_queue
                            .get(&other_k)
                            .cloned()
                            .unwrap_or_default();
                        let mut ou = store
                            .state()
                            .bot_up_next_queue
                            .get(&other_k)
                            .cloned()
                            .unwrap_or_default();
                        let before_len = ow.len() + oip.len() + ou.len();
                        ow.retain(|id| id != issue_id);
                        oip.retain(|id| id != issue_id);
                        ou.retain(|id| id != issue_id);
                        if ow.len() + oip.len() + ou.len() != before_len
                            && let Ok(other_uuid) = Uuid::parse_str(&other_k)
                        {
                            let other_bid = BotId::from_uuid(other_uuid);
                            batch.push(crate::store::StoredEvent::BotSlotQueueUpdated {
                                bot_id: other_bid,
                                waiting: ow,
                                in_progress: oip,
                                up_next: ou,
                            });
                            evicted_bots.push(other_bid);
                        }
                    }
                    let (outcome, started_run, updated_issue_opt) = {
                        let Some(issue_rec) = store.state().issues.get(issue_id) else {
                            return Err((ErrorCode::NotFound, "issue not found".to_owned()));
                        };
                        let issue_project_id = issue_rec.project_id;
                        let bid_str = bid.to_string();
                        let updated_issue = if issue_rec.bot_assignee != Some(*bid)
                            || issue_rec.properties.get("assignee_bot_id") != Some(&bid_str)
                        {
                            let mut updated = issue_rec.clone();
                            updated.bot_assignee = Some(*bid);
                            updated
                                .properties
                                .insert("assignee_bot_id".to_owned(), bid_str);
                            updated.revision += 1;
                            updated.updated_at = Ok::<_, String>(format_unix_secs(now_unix_secs()))
                                .unwrap_or_else(|_| {
                                    synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z")
                                        .expect("valid")
                                });
                            Some(updated)
                        } else {
                            None
                        };
                        let (outcome, started_run) = match target_section {
                            SlotTargetSection::Waiting => {
                                let max_w = conc.and_then(|c| c.max_waiting);
                                if max_w.is_some_and(|m| waiting.len() as u32 >= m) {
                                    up_next.push(*issue_id);
                                    (SlotAssignOutcome::QueuedSlotFull, None)
                                } else {
                                    waiting.push(*issue_id);
                                    (SlotAssignOutcome::Waiting, None)
                                }
                            }
                            SlotTargetSection::InProgress => {
                                let max_ip = conc.and_then(|c| c.max_in_progress);
                                if max_ip.is_some_and(|m| in_progress.len() as u32 >= m) {
                                    up_next.push(*issue_id);
                                    (SlotAssignOutcome::QueuedSlotFull, None)
                                } else {
                                    let run = synapse::somad::TaskRunRecord {
                                        run_id: synapse::ids::RunId::new_v4(),
                                        issue_id: *issue_id,
                                        bot_id: *bid,
                                        host_id: *target_host_id,
                                        state: synapse::somad::RunState::Queued,
                                        started_at: Ok::<_, String>(format_unix_secs(
                                            now_unix_secs(),
                                        ))
                                        .unwrap_or_else(|_| {
                                            synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z")
                                                .expect("valid")
                                        }),
                                        finished_at: None,
                                        latest_run_seq: 0,
                                    };
                                    batch.push(crate::store::StoredEvent::RunUpdated(run.clone()));
                                    in_progress.push(*issue_id);
                                    (SlotAssignOutcome::Started, Some((run, issue_project_id)))
                                }
                            }
                            SlotTargetSection::SquadIntake => unreachable!(),
                        };
                        (outcome, started_run, updated_issue)
                    };
                    if let Some(ref updated) = updated_issue_opt {
                        batch.push(crate::store::StoredEvent::IssueUpdated(updated.clone()));
                    }
                    let started_run_id = started_run.as_ref().map(|(r, _)| r.run_id);
                    batch.push(crate::store::StoredEvent::BotSlotQueueUpdated {
                        bot_id: *bid,
                        waiting,
                        in_progress,
                        up_next,
                    });
                    let resp = SomadResponse::SlotAssigned {
                        profile_id: *profile_id,
                        target_host_id: *target_host_id,
                        issue_id: *issue_id,
                        outcome,
                        run_id: started_run_id,
                        capacity_revision: Some(cap_rev),
                        squad_intake_revision: None,
                        intake_id: None,
                    };
                    batch.push(crate::store::StoredEvent::CommandRecorded {
                        principal: ctx.principal_uuid,
                        command_id: command_id.as_uuid(),
                        request_digest: full_digest,
                        response: resp.clone(),
                    });
                    batch.push(crate::store::StoredEvent::PendingAuditRecorded(
                        make_pending_audit(
                            policy.policy_generation,
                            ctx,
                            *command_id,
                            "dispatch.assign_task",
                            format!(
                                "profile={profile_id} target_host_id={target_host_id} issue={issue_id} bot={bid} command_id={}",
                                command_id.as_uuid()
                            ),
                            true,
                            "allowed",
                        ),
                    ));
                    let issue_span = u64::from(updated_issue_opt.is_some());
                    let run_span = u64::from(started_run.is_some());
                    let wal_span = issue_span + run_span + 1 + evicted_bots.len() as u64;
                    let seq = store
                        .append_atomic_batch_with_span(batch, wal_span)
                        .map_err(|e| {
                            (
                                ErrorCode::Internal,
                                format!("slot assign atomic WAL write failed: {e}"),
                            )
                        })?;
                    let mut next_seq = seq.0;
                    if let Some(issue) = updated_issue_opt {
                        let issue_seq = synapse::ids::Sequence(next_seq);
                        next_seq += 1;
                        store.record_broadcast(crate::store::BroadcastEvent {
                            sequence: issue_seq,
                            target_hint: crate::store::EventTargetHint::Issue {
                                project_id: issue.project_id,
                                issue_id: issue.issue_id,
                            },
                            event: SomadEvent::IssueUpdated { issue },
                            peer_tainted: false,
                            inbox_principal: None,
                        });
                    }
                    if let Some((run, issue_project_id)) = started_run {
                        let run_seq = synapse::ids::Sequence(next_seq);
                        next_seq += 1;
                        store.record_broadcast(crate::store::BroadcastEvent {
                            sequence: run_seq,
                            target_hint: crate::store::EventTargetHint::Issue {
                                project_id: issue_project_id,
                                issue_id: *issue_id,
                            },
                            event: SomadEvent::RunUpdated { run },
                            peer_tainted: false,
                            inbox_principal: None,
                        });
                    }
                    let catalog_seq = synapse::ids::Sequence(next_seq);
                    next_seq += 1;
                    store.record_broadcast(crate::store::BroadcastEvent {
                        sequence: catalog_seq,
                        target_hint: crate::store::EventTargetHint::Catalog,
                        event: SomadEvent::CatalogUpdated {
                            host_id: HostId::from_uuid(Uuid::nil()),
                            policy_generation: 0,
                            issuer_host_id: None,
                            profile_id: None,
                            space_id: None,
                            layout_revision: None,
                            favorites: None,
                            spaces: None,
                            changed: vec![PlacementDeltaEntry {
                                target_host_id: HostId::from_uuid(Uuid::nil()),
                                bot_id: Some(*bid),
                                squad_id: None,
                                placement: SpacePlacementKind::Standalone,
                                sort_order: 0,
                                collapsed_default: None,
                            }],
                            host: None,
                            bot: None,
                            squad: None,
                            vault: None,
                        },
                        peer_tainted: false,
                        inbox_principal: None,
                    });
                    for (idx, other_bid) in evicted_bots.into_iter().enumerate() {
                        store.record_broadcast(crate::store::BroadcastEvent {
                            sequence: synapse::ids::Sequence(next_seq + idx as u64),
                            target_hint: crate::store::EventTargetHint::Catalog,
                            event: SomadEvent::CatalogUpdated {
                                host_id: HostId::from_uuid(Uuid::nil()),
                                policy_generation: 0,
                                issuer_host_id: None,
                                profile_id: None,
                                space_id: None,
                                layout_revision: None,
                                favorites: None,
                                spaces: None,
                                changed: vec![PlacementDeltaEntry {
                                    target_host_id: HostId::from_uuid(Uuid::nil()),
                                    bot_id: Some(other_bid),
                                    squad_id: None,
                                    placement: SpacePlacementKind::Standalone,
                                    sort_order: 0,
                                    collapsed_default: None,
                                }],
                                host: None,
                                bot: None,
                                squad: None,
                                vault: None,
                            },
                            peer_tainted: false,
                            inbox_principal: None,
                        });
                    }
                    for b in store.drain_broadcasts() {
                        let _ = node.events_tx.send(b);
                    }
                    drop(store);
                    if let Some(run_id) = started_run_id {
                        let node_exec = std::sync::Arc::clone(node);
                        let iid = *issue_id;
                        let bot = *bid;
                        let caller_uuid = ctx.principal_uuid;
                        let pid = *profile_id;
                        tokio::spawn(async move {
                            let _ = node_exec
                                .execute_and_finish_run_with_context(
                                    run_id,
                                    iid,
                                    bot,
                                    caller_uuid,
                                    Some(pid),
                                    false,
                                    None,
                                )
                                .await;
                        });
                    }
                    flush_pending_audits(node).await;
                    Ok((resp, Vec::new()))
                }
            }
        }
        SomadRequest::AssignProjectToBotOrTeam {
            command_id,
            profile_id,
            target_host_id,
            project_id,
            target,
            expected_capacity_revision,
            expected_intake_revision,
        } => {
            if let Some(cached) =
                check_cached_command(node, ctx.principal_uuid, *command_id, &full_digest).await?
            {
                return Ok((cached, Vec::new()));
            }
            if !is_human_owner(&policy, ctx, &actor) {
                audit_profiles_spaces(
                    node,
                    policy.policy_generation,
                    ctx,
                    "dispatch.assign_project",
                    &format!("profile={profile_id} project={project_id}"),
                    false,
                    "caller lacks project dispatch authority",
                )
                .await;
                return Err((
                    ErrorCode::Forbidden,
                    "caller lacks project dispatch authority".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            let sq_id = match target {
                ProjectAssignmentTarget::Squad { squad_id } => Some(*squad_id),
                ProjectAssignmentTarget::Bot { bot_id } => store
                    .state()
                    .squads
                    .values()
                    .find_map(|sq| (sq.leader_bot_id == Some(*bot_id)).then_some(sq.squad_id)),
            };
            if let Some(squad_id) = sq_id {
                if !store.state().squads.contains_key(&squad_id) {
                    return Err((ErrorCode::NotFound, "squad not found".to_owned()));
                }
                let Some(proj) = store.state().projects.get(project_id).cloned() else {
                    return Err((ErrorCode::NotFound, "project not found".to_owned()));
                };
                if !policy.can_view_project(proj.workspace_id, *project_id, &actor, &[actor]) {
                    return Err((ErrorCode::Forbidden, "project access denied".to_owned()));
                }
                let visible_projects: BTreeSet<ProjectId> = store
                    .state()
                    .projects
                    .values()
                    .filter(|p| {
                        policy.can_view_project(p.workspace_id, p.project_id, &actor, &[actor])
                    })
                    .map(|p| p.project_id)
                    .collect();
                let cur_rev = store.viewer_squad_intake_revision(
                    *profile_id,
                    *target_host_id,
                    squad_id,
                    &visible_projects,
                );
                let Some(exp) = expected_intake_revision else {
                    return Err((
                        ErrorCode::Malformed,
                        "expected_intake_revision is required for squad assignment".to_owned(),
                    ));
                };
                if *exp != cur_rev {
                    return Err((
                        ErrorCode::RevisionConflict,
                        format!("expected intake_revision {exp}, actual is {cur_rev}"),
                    ));
                }
                let iid = Uuid::now_v7();
                let now = format_unix_secs(now_unix_secs());
                let item = SquadIntakeItem {
                    intake_id: iid,
                    profile_id: *profile_id,
                    target_host_id: *target_host_id,
                    squad_id,
                    project_id: Some(*project_id),
                    issue_id: None,
                    title: proj.name,
                    status: "queued".to_owned(),
                    revision: 1,
                    created_at: Ok::<_, String>(now.clone()).unwrap_or_else(|_| {
                        synapse::ids::Timestamp::parse("2026-12-31T00:00:00Z").expect("valid")
                    }),
                };
                let resp = SomadResponse::ProjectAssigned {
                    profile_id: *profile_id,
                    target_host_id: *target_host_id,
                    project_id: *project_id,
                    target: target.clone(),
                    squad_intake_revision: Some(cur_rev + 1),
                    intake_id: Some(iid),
                };
                let audit = make_pending_audit(
                    policy.policy_generation,
                    ctx,
                    *command_id,
                    "dispatch.assign_project",
                    format!(
                        "profile={profile_id} project={project_id} target={target:?} command_id={}",
                        command_id.as_uuid()
                    ),
                    true,
                    "allowed",
                );
                store
                    .commit_squad_intake_with_command(
                        item,
                        ctx.principal_uuid,
                        *command_id,
                        full_digest,
                        resp.clone(),
                        audit,
                    )
                    .map_err(|e| {
                        (
                            ErrorCode::Internal,
                            format!("squad intake WAL write failed: {e}"),
                        )
                    })?;
                for b in store.drain_broadcasts() {
                    let _ = node.events_tx.send(b);
                }
                drop(store);
                flush_pending_audits(node).await;
                Ok((resp, Vec::new()))
            } else {
                let ProjectAssignmentTarget::Bot { bot_id } = target else {
                    return Err((ErrorCode::NotFound, "squad not found".to_owned()));
                };
                let Some(bot_slug) = policy.bots_by_id.get(&bot_id.as_uuid()).cloned() else {
                    return Err((ErrorCode::NotFound, "bot not found".to_owned()));
                };
                let Some(proj) = store.state().projects.get(project_id).cloned() else {
                    return Err((ErrorCode::NotFound, "project not found".to_owned()));
                };
                if !policy.can_view_project(proj.workspace_id, *project_id, &actor, &[actor]) {
                    return Err((ErrorCode::Forbidden, "project access denied".to_owned()));
                }
                let cfg = node.live_config.read().await.clone();
                if cfg
                    .bots
                    .get(&bot_slug)
                    .is_some_and(|b| b.bot_role == BotRoleConfig::Lead)
                {
                    return Err((
                        ErrorCode::Malformed,
                        "lead bot cannot receive personal worker assignment; assign via squad"
                            .to_owned(),
                    ));
                }
                let cur_cap_rev = store.bot_capacity_revision(*bot_id);
                let Some(exp) = expected_capacity_revision else {
                    return Err((
                        ErrorCode::Malformed,
                        "expected_capacity_revision is required for worker assignment".to_owned(),
                    ));
                };
                if *exp != cur_cap_rev {
                    return Err((
                        ErrorCode::RevisionConflict,
                        format!("expected capacity_revision {exp}, actual is {cur_cap_rev}"),
                    ));
                }
                let mut props = BTreeMap::new();
                props.insert("assignee_bot_id".to_owned(), bot_id.to_string());
                props.insert("profile_id".to_owned(), profile_id.to_string());
                props.insert("assignment_kind".to_owned(), "project_drop".to_owned());
                let (issue, mut batch) = prepare_new_issue_events(
                    &store,
                    *project_id,
                    format!("Project assignment: {}", proj.name),
                    format!("Assigned project {} to bot {}", proj.name, bot_slug),
                    props,
                    ctx.principal_uuid,
                    synapse::ids::Sequence(store.state().high_water + 1),
                )?;
                batch.push(build_enqueue_bot_task_event(
                    &store,
                    &cfg,
                    &bot_slug,
                    *bot_id,
                    issue.issue_id,
                ));
                let resp = SomadResponse::ProjectAssigned {
                    profile_id: *profile_id,
                    target_host_id: *target_host_id,
                    project_id: *project_id,
                    target: target.clone(),
                    squad_intake_revision: None,
                    intake_id: Some(issue.issue_id.as_uuid()),
                };
                batch.push(crate::store::StoredEvent::CommandRecorded {
                    principal: ctx.principal_uuid,
                    command_id: command_id.as_uuid(),
                    request_digest: full_digest,
                    response: resp.clone(),
                });
                batch.push(crate::store::StoredEvent::PendingAuditRecorded(
                    make_pending_audit(
                        policy.policy_generation,
                        ctx,
                        *command_id,
                        "dispatch.assign_project",
                        format!(
                            "profile={profile_id} project={project_id} target={target:?} command_id={}",
                            command_id.as_uuid()
                        ),
                        true,
                        "allowed",
                    ),
                ));
                let seq = store.append_atomic_batch(batch).map_err(|e| {
                    (
                        ErrorCode::Internal,
                        format!("project assignment atomic WAL write failed: {e}"),
                    )
                })?;
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: seq,
                    target_hint: crate::store::EventTargetHint::Project(*project_id),
                    event: SomadEvent::IssueUpdated {
                        issue: issue.clone(),
                    },
                    peer_tainted: false,
                    inbox_principal: None,
                });
                let inbox_item = synapse::somad::InboxItem {
                    issue_id: issue.issue_id,
                    issue_key: issue.key,
                    title: issue.title,
                    unread: true,
                    archived: false,
                    subscribed: true,
                    snoozed_until: None,
                    latest_sequence: seq,
                };
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: seq,
                    target_hint: crate::store::EventTargetHint::Inbox,
                    event: SomadEvent::InboxUpdated { item: inbox_item },
                    peer_tainted: false,
                    inbox_principal: Some(ctx.principal_uuid),
                });
                store.record_broadcast(crate::store::BroadcastEvent {
                    sequence: seq,
                    target_hint: crate::store::EventTargetHint::Catalog,
                    event: SomadEvent::CatalogUpdated {
                        host_id: HostId::from_uuid(Uuid::nil()),
                        policy_generation: 0,
                        issuer_host_id: None,
                        profile_id: None,
                        space_id: None,
                        layout_revision: None,
                        favorites: None,
                        spaces: None,
                        changed: vec![PlacementDeltaEntry {
                            target_host_id: HostId::from_uuid(Uuid::nil()),
                            bot_id: Some(*bot_id),
                            squad_id: None,
                            placement: SpacePlacementKind::Standalone,
                            sort_order: 0,
                            collapsed_default: None,
                        }],
                        host: None,
                        bot: None,
                        squad: None,
                        vault: None,
                    },
                    peer_tainted: false,
                    inbox_principal: None,
                });
                for b in store.drain_broadcasts() {
                    let _ = node.events_tx.send(b);
                }
                drop(store);
                flush_pending_audits(node).await;
                Ok((resp, Vec::new()))
            }
        }
        _ => Err((
            ErrorCode::Malformed,
            "not a profiles_spaces request".to_owned(),
        )),
    }
}

/// Ensures unused imports warnings don't fire for `BotHarnessScope`.
#[allow(dead_code)]
fn _keep_scope_type(_: BotHarnessScope) {}
