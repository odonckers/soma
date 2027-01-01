//! Pairing Mode / Multi-Human + Agent Group Chat helpers (`ADR-0013`, `SOMA-SPEC-PAIRING-CHAT`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::harness::CancellationToken;
use sha2::{Digest, Sha256};
use synapse::engram::authz::VaultId;
use synapse::ids::{BotId, ThreadId, TurnId};
use synapse::somad::{
    BotCapTierWire, GroupRoomRosterView, HistoryVisibilityMode, PrincipalRef, QueuedRoomTurnView,
    RoomBotMember, RoomHumanMember, RoomMention, RoomMentionKind, RoomPresenceEntry,
    RoomPrincipalKind, RoomRole, RoomScopeSummary, RoomTriggerMode, SessionKind, SessionRecord,
    TurnRecord,
};

use crate::authz::{
    AuthContext, AuthPrincipal, CompiledPolicy, canonical_viewer_id, evaluate_effective_scope,
    evaluate_effective_vault_scope,
};
use crate::config::{BotCapTier, PrincipalKind, VaultPerm};

/// Maximum number of bots fanned out from a single group-room message (`§4.2`).
pub const MAX_FANOUT_BOTS_PER_MESSAGE: usize = 4;

/// Maximum lifetime of an ephemeral `RoomPresence` entry in milliseconds (`§5.3`).
pub const ROOM_PRESENCE_TTL_MS: u64 = 8_000;

static NEXT_ADMISSION_ORDER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Returns a process-wide strictly increasing admission sequence for deterministic queue ordering.
pub fn next_admission_order() -> u64 {
    NEXT_ADMISSION_ORDER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Live state tracked per active or queued bot turn inside a `GroupRoom`.
#[derive(Debug, Clone)]
pub struct ActiveRoomTurn {
    pub turn_id: TurnId,
    pub thread_id: ThreadId,
    pub bot_id: BotId,
    pub initiator: AuthPrincipal,
    pub delegators: Vec<AuthPrincipal>,
    pub conf_audience: BTreeSet<String>,
    pub roster_revision: u64,
    pub cancel_token: CancellationToken,
    pub peer_tainted: bool,
    pub state: String,
    pub steer_guidance: Vec<String>,
    pub prompt_text: String,
    pub external_session_id: Option<String>,
    pub session_policy_generation: Option<u64>,
    pub session_provider_fingerprint: Option<String>,
    pub admission_order: u64,
}

/// Returns active/queued turns in deterministic admission order across events, snapshots, and roster reads.
pub fn ordered_room_queue_views(
    room_map: &std::collections::BTreeMap<TurnId, ActiveRoomTurn>,
    local_host_id: uuid::Uuid,
) -> Vec<QueuedRoomTurnView> {
    let mut entries: Vec<&ActiveRoomTurn> = room_map.values().collect();
    entries.sort_by_key(|t| (t.admission_order, t.turn_id));
    entries
        .into_iter()
        .map(|t| t.to_wire(local_host_id))
        .collect()
}

impl ActiveRoomTurn {
    pub fn to_wire(&self, local_host_id: uuid::Uuid) -> QueuedRoomTurnView {
        QueuedRoomTurnView {
            turn_id: self.turn_id,
            bot_id: self.bot_id,
            initiator_principal_id: canonical_viewer_id(local_host_id, &self.initiator),
            delegator_principal_ids: self
                .delegators
                .iter()
                .map(|p| canonical_viewer_id(local_host_id, p))
                .collect(),
            roster_revision: self.roster_revision,
            state: self.state.clone(),
        }
    }
}

/// Converts internal `BotCapTier` into the Synapse wire enum.
pub fn bot_cap_tier_to_wire(tier: BotCapTier) -> BotCapTierWire {
    match tier {
        BotCapTier::None => BotCapTierWire::None,
        BotCapTier::Observe => BotCapTierWire::Observe,
        BotCapTier::Chat => BotCapTierWire::Chat,
        BotCapTier::Act => BotCapTierWire::Act,
        BotCapTier::Approve => BotCapTierWire::Approve,
    }
}

/// Converts a `PrincipalRef` into an internal `AuthPrincipal`.
pub fn principal_ref_to_auth(p: &PrincipalRef) -> AuthPrincipal {
    AuthPrincipal {
        issuer: p.host_id.as_uuid(),
        kind: match p.kind {
            RoomPrincipalKind::Human => PrincipalKind::Human,
            RoomPrincipalKind::Bot => PrincipalKind::Bot,
        },
        id: p.id,
    }
}

/// Computes the deterministic short SHA-256 hex digest of a sorted viewer audience set.
pub fn audience_hash(canonical_ids: &BTreeSet<String>) -> String {
    let mut hasher = Sha256::new();
    for id in canonical_ids {
        hasher.update(id.as_bytes());
        hasher.update(b"\n");
    }
    let hex = crate::fs_util::hex_encode(&hasher.finalize());
    hex[..16].to_owned()
}

/// Returns the audience-isolated sandbox working directory for a `GroupRoom` bot turn (`INV-PAIR-02`).
pub fn group_room_sandbox_cwd(
    sandboxes_root: &Path,
    thread_id: ThreadId,
    bot_id: BotId,
    aud_hash: &str,
) -> PathBuf {
    sandboxes_root
        .join(format!("thread-{}", thread_id.as_uuid().simple()))
        .join(format!("bot-{}", bot_id.as_uuid().simple()))
        .join(format!("aud-{aud_hash}"))
}

/// Computes the full non-revoked room viewer set `V(R) = M_humans(R) ∪ O_live(R)` (`INV-PAIR-01`).
pub fn room_viewers(
    human_members: &[RoomHumanMember],
    live_observers: &[AuthPrincipal],
) -> BTreeSet<AuthPrincipal> {
    let mut viewers: BTreeSet<AuthPrincipal> = human_members
        .iter()
        .filter(|m| m.principal.kind == RoomPrincipalKind::Human)
        .map(|m| principal_ref_to_auth(&m.principal))
        .collect();
    for obs in live_observers {
        if obs.kind == PrincipalKind::Human {
            viewers.insert(*obs);
        }
    }
    viewers
}

/// Collects all candidate Vault refs declared in `policy` (grants + bot-owned Vaults).
pub fn collect_candidate_vaults(policy: &CompiledPolicy) -> Vec<String> {
    let mut vaults: Vec<String> = policy
        .vault_grants
        .iter()
        .flat_map(|(_, vs, _)| vs.iter().cloned())
        .collect();
    for b in policy.bots_by_slug.values() {
        for v in b.own_vaults.keys() {
            vaults.push(v.clone());
        }
    }
    vaults.sort();
    vaults.dedup();
    vaults
}

/// Computes the oracle-free per-caller `RoomScopeSummary` (`INV-PAIR-07`).
///
/// `excluded_caller_vaults = (Grants(caller) ∩ Grants(room_bots)) \ EffRoomVaults(R)`.
/// Never discloses names, counts, or existence of Vaults the caller cannot already read.
pub fn room_scope_summary(
    policy: &CompiledPolicy,
    session: &SessionRecord,
    caller: &AuthPrincipal,
    live_observers: &[AuthPrincipal],
) -> Option<RoomScopeSummary> {
    let SessionKind::GroupRoom {
        workspace_id,
        roster_revision,
        human_members,
        bot_participants,
        ..
    } = &session.kind
    else {
        return None;
    };

    let viewers = room_viewers(human_members, live_observers);
    let candidate_vaults = collect_candidate_vaults(policy);

    let caller_readable: BTreeSet<String> = candidate_vaults
        .iter()
        .filter(|v| {
            policy
                .grant_vault_perms(caller, v)
                .contains(&VaultPerm::Read)
        })
        .cloned()
        .collect();

    let mut bot_readable: BTreeSet<String> = BTreeSet::new();
    let mut eff_union: BTreeSet<String> = BTreeSet::new();

    for bm in bot_participants {
        let bot_principal = AuthPrincipal::local_bot(policy.host_id, bm.bot_id.as_uuid());
        for v in &candidate_vaults {
            if policy
                .grant_vault_perms(&bot_principal, v)
                .contains(&VaultPerm::Read)
            {
                bot_readable.insert(v.clone());
            }
        }
        let auth_ctx = AuthContext {
            actor: bot_principal,
            delegators: Vec::new(),
            channel_viewers: viewers.clone(),
            workspace_id: *workspace_id,
            profile_id: None,
            peer_ceiling: None,
            hops: 0,
            worker_depth: 0,
            workers_spawned: 0,
            active_handoff_ancestors: vec![bm.bot_id.as_uuid()],
            policy_generation: policy.policy_generation,
        };
        let eff_map = evaluate_effective_vault_scope(policy, &auth_ctx, &candidate_vaults);
        for (v, perms) in eff_map {
            if perms.contains(&VaultPerm::Read) {
                eff_union.insert(v);
            }
        }
    }

    let excluded: BTreeSet<String> = caller_readable
        .iter()
        .filter(|v| {
            let mask = synapse::security_kernel::excluded_caller_vaults_mask(
                1,
                u16::from(bot_readable.contains(*v)),
                u16::from(eff_union.contains(*v)),
            );
            mask != 0
        })
        .cloned()
        .collect();

    let to_vault_id = |slug: &str| -> VaultId {
        let key = format!("soma:vault:{slug}");
        VaultId::from_uuid(uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_URL,
            key.as_bytes(),
        ))
    };

    Some(RoomScopeSummary {
        roster_revision: *roster_revision,
        effective_vaults: eff_union.iter().map(|v| to_vault_id(v)).collect(),
        excluded_caller_vaults: excluded.iter().map(|v| to_vault_id(v)).collect(),
    })
}

/// Evaluates whether a `TurnRecord` is visible to `caller_principal` under `from_join`
/// and `conf_audience` rules (`INV-PAIR-03`).
pub fn is_turn_visible_to_member(
    session: &SessionRecord,
    turn: &TurnRecord,
    caller: &AuthPrincipal,
    v_now_ids: &BTreeSet<String>,
) -> bool {
    let SessionKind::GroupRoom {
        history_visibility,
        human_members,
        ..
    } = &session.kind
    else {
        return true;
    };

    let member = human_members
        .iter()
        .find(|m| principal_ref_to_auth(&m.principal) == *caller);
    synapse::security_kernel::is_turn_visible_with_history_mode_kernel(
        member.is_some(),
        *history_visibility == HistoryVisibilityMode::FromJoin,
        turn.sequence.0,
        member.map_or(0, |m| m.join_sequence),
        !turn.conf_audience.is_empty(),
        v_now_ids.is_subset(&turn.conf_audience),
    )
}

/// Recomputes each bot's `effective_room_tier` from the current room roster (`§2.1`).
pub fn recompute_bot_room_tiers(
    policy: &CompiledPolicy,
    workspace_id: Option<synapse::ids::WorkspaceId>,
    human_members: &[RoomHumanMember],
    bot_participants: &mut [RoomBotMember],
    live_observers: &[AuthPrincipal],
) {
    let viewers = room_viewers(human_members, live_observers);
    let candidate_vaults = collect_candidate_vaults(policy);
    for bm in bot_participants.iter_mut() {
        let auth_ctx = AuthContext {
            actor: AuthPrincipal::local_bot(policy.host_id, bm.bot_id.as_uuid()),
            delegators: Vec::new(),
            channel_viewers: viewers.clone(),
            workspace_id,
            profile_id: None,
            peer_ceiling: None,
            hops: 0,
            worker_depth: 0,
            workers_spawned: 0,
            active_handoff_ancestors: vec![bm.bot_id.as_uuid()],
            policy_generation: policy.policy_generation,
        };
        let eff = evaluate_effective_scope(policy, &auth_ctx, &bm.slug, &candidate_vaults, None);
        bm.effective_room_tier = bot_cap_tier_to_wire(eff.tier);
    }
}

/// Builds an atomic `GroupRoomRosterView` for `caller` from a single session snapshot.
pub fn build_roster_view(
    policy: &CompiledPolicy,
    session: &SessionRecord,
    caller: &AuthPrincipal,
    live_observers: &[AuthPrincipal],
    live_presence: Vec<RoomPresenceEntry>,
    turn_queue: Vec<QueuedRoomTurnView>,
) -> Option<GroupRoomRosterView> {
    let SessionKind::GroupRoom {
        workspace_id,
        roster_revision,
        settings_revision,
        trigger_mode,
        lead_bot_id,
        history_visibility,
        human_members,
        bot_participants,
        archived,
        require_distinct_approver,
        ..
    } = &session.kind
    else {
        return None;
    };

    let mut bots = bot_participants.clone();
    recompute_bot_room_tiers(
        policy,
        *workspace_id,
        human_members,
        &mut bots,
        live_observers,
    );
    let scope_summary = room_scope_summary(policy, session, caller, live_observers)?;

    Some(GroupRoomRosterView {
        session_id: session.session_id,
        thread_id: session.thread_id,
        roster_revision: *roster_revision,
        settings_revision: *settings_revision,
        trigger_mode: *trigger_mode,
        lead_bot_id: *lead_bot_id,
        history_visibility: *history_visibility,
        archived: *archived,
        require_distinct_approver: *require_distinct_approver,
        human_members: human_members.clone(),
        bot_participants: bots,
        live_presence,
        scope_summary,
        turn_queue,
    })
}

/// Returns the caller's `RoomRole` if they are in `human_members`.
pub fn find_member_role(
    human_members: &[RoomHumanMember],
    caller: &AuthPrincipal,
) -> Option<RoomRole> {
    human_members
        .iter()
        .find(|m| principal_ref_to_auth(&m.principal) == *caller)
        .map(|m| m.role)
}

/// Canonically parses `@<slug>` mentions from `text` merged with explicit wire mentions.
pub fn parse_mentions(
    text: &str,
    human_members: &[RoomHumanMember],
    bot_participants: &[RoomBotMember],
    explicit: &[RoomMention],
) -> Vec<RoomMention> {
    let mut seen: BTreeSet<(RoomMentionKind, String)> = BTreeSet::new();
    let mut out = Vec::new();
    let mut push = |kind: RoomMentionKind, id: String| {
        if seen.insert((kind, id.clone())) {
            out.push(RoomMention {
                kind,
                principal_id: id,
            });
        }
    };

    for m in explicit {
        push(m.kind, m.principal_id.clone());
    }

    let bot_by_slug: BTreeMap<&str, &RoomBotMember> = bot_participants
        .iter()
        .map(|b| (b.slug.as_str(), b))
        .collect();
    let human_by_slug: BTreeMap<&str, &RoomHumanMember> = human_members
        .iter()
        .map(|h| (h.principal.slug.as_str(), h))
        .collect();

    for token in text.split_whitespace() {
        let Some(rest) = token.strip_prefix('@') else {
            continue;
        };
        let slug = rest.trim_end_matches(|c: char| !c.is_alphanumeric() && c != '-' && c != '_');
        if slug.is_empty() {
            continue;
        }
        if bot_by_slug.contains_key(slug) {
            push(RoomMentionKind::Bot, format!("bot:{slug}"));
        } else if human_by_slug.contains_key(slug) {
            push(RoomMentionKind::Human, format!("human:{slug}"));
        }
    }
    out
}

/// Determines which room bots should be dispatched for a message (`§4.2`).
pub fn select_target_bots(
    trigger_mode: RoomTriggerMode,
    lead_bot_id: Option<BotId>,
    bot_participants: &[RoomBotMember],
    mentions: &[RoomMention],
    human_only: bool,
) -> Vec<BotId> {
    if human_only || bot_participants.is_empty() {
        return Vec::new();
    }

    let mut targets = Vec::new();
    let mut seen = BTreeSet::new();
    let mut saw_human_mention = false;
    let mut saw_bot_mention = false;

    for m in mentions {
        match m.kind {
            RoomMentionKind::Human => saw_human_mention = true,
            RoomMentionKind::Bot => {
                saw_bot_mention = true;
                let slug = m
                    .principal_id
                    .strip_prefix("bot:")
                    .unwrap_or(&m.principal_id);
                if let Some(bot) = bot_participants
                    .iter()
                    .find(|b| b.slug == slug || b.bot_id.to_string() == m.principal_id)
                    && seen.insert(bot.bot_id)
                {
                    targets.push(bot.bot_id);
                    if targets.len() >= MAX_FANOUT_BOTS_PER_MESSAGE {
                        return targets;
                    }
                }
            }
        }
    }

    if saw_bot_mention {
        return targets;
    }

    if trigger_mode == RoomTriggerMode::LeadAuto
        && !saw_human_mention
        && let Some(lead) = lead_bot_id
        && bot_participants.iter().any(|b| b.bot_id == lead)
    {
        targets.push(lead);
    }

    targets
}

/// Returns `true` when `req` is handled by the `"group_chat_pairing"` RPC dispatcher.
pub fn is_group_room_request(req: &synapse::somad::SomadRequest) -> bool {
    use synapse::somad::SomadRequest;
    matches!(
        req,
        SomadRequest::CreateGroupRoom { .. }
            | SomadRequest::UpdateGroupRoom { .. }
            | SomadRequest::AddRoomMember { .. }
            | SomadRequest::UpdateRoomMember { .. }
            | SomadRequest::RemoveRoomMember { .. }
            | SomadRequest::AddRoomBot { .. }
            | SomadRequest::RemoveRoomBot { .. }
            | SomadRequest::GetRoomRoster { .. }
            | SomadRequest::SetRoomPresence { .. }
    )
}

impl crate::server::SomadNode {
    /// Returns live human observers currently subscribed to `thread_id`.
    pub async fn live_room_observers(&self, thread_id: ThreadId) -> Vec<AuthPrincipal> {
        self.live_thread_viewers
            .read()
            .await
            .get(&thread_id)
            .map(|m| m.values().copied().collect())
            .unwrap_or_default()
    }

    /// Reads non-expired ephemeral presence entries for `thread_id`.
    pub async fn read_live_presence(&self, thread_id: ThreadId) -> Vec<RoomPresenceEntry> {
        let now = tokio::time::Instant::now();
        let guard = self.room_presence.read().await;
        let Some(entries) = guard.get(&thread_id) else {
            return Vec::new();
        };
        entries
            .iter()
            .filter_map(|(principal_id, (activity, expires_at, _conn_id))| {
                if *expires_at <= now {
                    return None;
                }
                let rem = expires_at.saturating_duration_since(now);
                let ms = u64::try_from(rem.as_millis())
                    .unwrap_or(ROOM_PRESENCE_TTL_MS)
                    .min(ROOM_PRESENCE_TTL_MS);
                Some(RoomPresenceEntry {
                    principal_id: principal_id.clone(),
                    activity: *activity,
                    expires_in_ms: ms,
                })
            })
            .collect()
    }

    /// Clears a principal's ephemeral room presence immediately (zero WAL write).
    pub async fn clear_room_presence(&self, thread_id: ThreadId, canonical_id: &str) {
        let removed = {
            let mut guard = self.room_presence.write().await;
            let was_present = guard
                .get_mut(&thread_id)
                .and_then(|m| m.remove(canonical_id))
                .is_some();
            if guard.get(&thread_id).is_some_and(BTreeMap::is_empty) {
                guard.remove(&thread_id);
            }
            was_present
        };
        if removed {
            let _ = self
                .room_presence_tx
                .send(synapse::somad::RoomPresenceFrame {
                    thread_id,
                    principal_id: canonical_id.to_owned(),
                    activity: synapse::somad::RoomPresenceActivity::Idle,
                    expires_in_ms: 0,
                });
        }
    }

    /// Clears a principal's ephemeral room presence only when owned by `owner_conn_id` (#8).
    pub async fn clear_room_presence_if_owner(
        &self,
        thread_id: ThreadId,
        canonical_id: &str,
        owner_conn_id: u64,
    ) {
        let removed = {
            let mut guard = self.room_presence.write().await;
            let matches_owner = guard
                .get(&thread_id)
                .and_then(|m| m.get(canonical_id))
                .is_some_and(|(_, _, cid)| *cid == owner_conn_id);
            let was_present = if matches_owner {
                guard
                    .get_mut(&thread_id)
                    .and_then(|m| m.remove(canonical_id))
                    .is_some()
            } else {
                false
            };
            if guard.get(&thread_id).is_some_and(BTreeMap::is_empty) {
                guard.remove(&thread_id);
            }
            was_present
        };
        if removed {
            let _ = self
                .room_presence_tx
                .send(synapse::somad::RoomPresenceFrame {
                    thread_id,
                    principal_id: canonical_id.to_owned(),
                    activity: synapse::somad::RoomPresenceActivity::Idle,
                    expires_in_ms: 0,
                });
        }
    }

    /// Reads the live queued/running room turns formatted for `GroupRoomRosterView`.
    pub async fn read_room_turn_queue(
        &self,
        thread_id: ThreadId,
        local_host_id: uuid::Uuid,
    ) -> Vec<QueuedRoomTurnView> {
        self.active_room_turns
            .lock()
            .await
            .get(&thread_id)
            .map(|m| ordered_room_queue_views(m, local_host_id))
            .unwrap_or_default()
    }
}

fn validate_member_admission(
    policy: &CompiledPolicy,
    workspace_id: Option<synapse::ids::WorkspaceId>,
    project_id: Option<synapse::ids::ProjectId>,
    member: &AuthPrincipal,
    role: RoomRole,
    bot_participants: &[RoomBotMember],
) -> Result<(), (synapse::error::ErrorCode, String)> {
    use synapse::error::ErrorCode;
    if let Some(ws_id) = workspace_id
        && !policy.can_view_workspace(ws_id, member, &[])
    {
        return Err((
            ErrorCode::Forbidden,
            "member cannot view room workspace".to_owned(),
        ));
    }
    if let Some(pid) = project_id
        && let Some(ws_id) = workspace_id
        && !policy.can_view_project(ws_id, pid, member, &[])
    {
        return Err((
            ErrorCode::Forbidden,
            "member cannot view room project".to_owned(),
        ));
    }
    let min_tier = match role {
        RoomRole::Observer => BotCapTier::Observe,
        RoomRole::Owner | RoomRole::Member => BotCapTier::Chat,
    };
    for bm in bot_participants {
        if policy.grant_tier(member, &bm.slug) < min_tier {
            return Err((
                ErrorCode::Forbidden,
                format!("member lacks required grant tier on bot {}", bm.slug),
            ));
        }
    }
    if member.issuer != policy.host_id {
        let now = crate::fs_util::now_unix_secs();
        let peer_ok = policy
            .peers_by_host_id
            .get(&member.issuer)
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
            return Err((
                ErrorCode::Forbidden,
                "remote peer member lacks active PeerAction::GroupChat grant".to_owned(),
            ));
        }
    }
    Ok(())
}

fn resolve_bot_member(
    policy: &CompiledPolicy,
    bot_id: BotId,
    added_by: PrincipalRef,
) -> Result<RoomBotMember, (synapse::error::ErrorCode, String)> {
    use synapse::error::ErrorCode;
    let bot = policy
        .bots_by_slug
        .values()
        .find(|b| b.id == bot_id.as_uuid())
        .ok_or_else(|| (ErrorCode::NotFound, "bot not found".to_owned()))?;
    if bot.contact == synapse::visibility::ContactVisibility::Internal {
        return Err((
            ErrorCode::Forbidden,
            "internal bots cannot be added to a group room (INV-AUTH-08)".to_owned(),
        ));
    }
    Ok(RoomBotMember {
        bot_id,
        slug: bot.slug.clone(),
        added_by,
        effective_room_tier: BotCapTierWire::None,
    })
}

/// Dispatches all `"group_chat_pairing"` `SomadRequest` variants.
#[allow(clippy::too_many_lines)]
pub async fn handle_request(
    node: &crate::server::SomadNode,
    ctx: &crate::server::ConnectionContext,
    policy: &CompiledPolicy,
    req: synapse::somad::SomadRequest,
    full_digest: String,
    owner_conn_id: u64,
) -> Result<synapse::somad::SomadResponse, (synapse::error::ErrorCode, String)> {
    use synapse::error::ErrorCode;
    use synapse::ids::{HostId, Sequence, SessionId};
    use synapse::somad::{
        RoomPresenceActivity, RoomPresenceFrame, RoomTurnCancelReason, SomadEvent, SomadRequest,
        SomadResponse,
    };

    let caller = crate::server::SomadNode::caller_auth_principal(policy, ctx);
    let caller_slug = policy
        .humans_by_id
        .get(&caller.id)
        .cloned()
        .unwrap_or_else(|| {
            ctx.principal_id
                .strip_prefix("human:")
                .unwrap_or(&ctx.principal_id)
                .to_owned()
        });
    let caller_ref = PrincipalRef {
        host_id: HostId::from_uuid(caller.issuer),
        kind: RoomPrincipalKind::Human,
        id: caller.id,
        slug: caller_slug,
    };

    match req {
        SomadRequest::CreateGroupRoom {
            command_id,
            title,
            workspace_id,
            project_id,
            human_members,
            bot_participants,
            trigger_mode,
            lead_bot_id,
            history_visibility,
            require_distinct_approver,
        } => {
            if title.trim().is_empty() || title.chars().count() > 160 {
                return Err((
                    ErrorCode::Malformed,
                    "group room title must be 1..=160 chars".to_owned(),
                ));
            }
            if history_visibility == HistoryVisibilityMode::FullRoomHistory {
                return Err((
                    ErrorCode::Forbidden,
                    "new group rooms must start with history_visibility = from_join".to_owned(),
                ));
            }
            if ctx.role.effective_role() == &synapse::visibility::ConnectionRole::Observer {
                return Err((
                    ErrorCode::Forbidden,
                    "observers cannot create group rooms".to_owned(),
                ));
            }

            let mut store = node.store.write().await;
            if let Some(cached) = store
                .check_command(ctx.principal_uuid, command_id, &full_digest)
                .map_err(|c| (c, "command id check failed".to_owned()))?
            {
                return Ok(cached);
            }

            let mut bots = Vec::new();
            let mut seen_bots = BTreeSet::new();
            for bid in bot_participants {
                if seen_bots.insert(bid) {
                    bots.push(resolve_bot_member(policy, bid, caller_ref.clone())?);
                }
            }
            if trigger_mode == RoomTriggerMode::LeadAuto {
                let Some(lead) = lead_bot_id else {
                    return Err((
                        ErrorCode::Malformed,
                        "lead_bot_id is required when trigger_mode is lead_auto".to_owned(),
                    ));
                };
                if !bots.iter().any(|b| b.bot_id == lead) {
                    return Err((
                        ErrorCode::Malformed,
                        "lead_bot_id must belong to bot_participants".to_owned(),
                    ));
                }
            }

            let now_ts = crate::fs_util::now_timestamp();
            let join_seq = store.state().high_water + 1;
            let mut members = Vec::new();
            let mut seen_humans = BTreeSet::new();

            // Creator is always an Owner.
            let creator_auth = principal_ref_to_auth(&caller_ref);
            validate_member_admission(
                policy,
                workspace_id,
                project_id,
                &creator_auth,
                RoomRole::Owner,
                &bots,
            )?;
            seen_humans.insert(creator_auth);
            members.push(RoomHumanMember {
                principal: caller_ref.clone(),
                role: RoomRole::Owner,
                join_sequence: join_seq,
                added_by: caller_ref.clone(),
                joined_at: now_ts.clone(),
            });

            for m_ref in human_members {
                let m_auth = principal_ref_to_auth(&m_ref);
                if m_ref.kind != RoomPrincipalKind::Human {
                    return Err((
                        ErrorCode::Malformed,
                        "human_members must contain only human principals".to_owned(),
                    ));
                }
                if seen_humans.insert(m_auth) {
                    validate_member_admission(
                        policy,
                        workspace_id,
                        project_id,
                        &m_auth,
                        RoomRole::Member,
                        &bots,
                    )?;
                    members.push(RoomHumanMember {
                        principal: m_ref,
                        role: RoomRole::Member,
                        join_sequence: join_seq,
                        added_by: caller_ref.clone(),
                        joined_at: now_ts.clone(),
                    });
                }
            }

            recompute_bot_room_tiers(policy, workspace_id, &members, &mut bots, &[]);

            let session_id = SessionId::new_v4();
            let thread_id = ThreadId::new_v4();
            let session = SessionRecord {
                session_id,
                thread_id,
                title,
                peer_tainted: false,
                latest_sequence: Sequence(join_seq),
                kind: SessionKind::GroupRoom {
                    workspace_id,
                    project_id,
                    host_id: HostId::from_uuid(policy.host_id),
                    created_by: caller_ref,
                    roster_revision: 1,
                    settings_revision: 1,
                    trigger_mode,
                    lead_bot_id,
                    history_visibility: HistoryVisibilityMode::FromJoin,
                    human_members: members,
                    bot_participants: bots,
                    archived: false,
                    require_distinct_approver,
                },
            };
            let roster = build_roster_view(policy, &session, &caller, &[], Vec::new(), Vec::new())
                .ok_or_else(|| {
                    (
                        ErrorCode::Internal,
                        "failed to build room roster".to_owned(),
                    )
                })?;
            let resp = SomadResponse::GroupRoom {
                session: session.clone(),
                roster,
            };
            store
                .create_group_room(
                    session,
                    Some((ctx.principal_uuid, command_id, full_digest, resp.clone())),
                )
                .map_err(|c| (c, "failed to create group room".to_owned()))?;
            for evt in store.drain_broadcasts() {
                let _ = node.events_tx.send(evt);
            }
            Ok(resp)
        }
        SomadRequest::UpdateGroupRoom {
            command_id,
            thread_id,
            base_settings_revision,
            title,
            trigger_mode,
            lead_bot_id,
            history_visibility,
            approval_id,
            archived,
            require_distinct_approver,
        } => {
            let mut store = node.store.write().await;
            if let Some(cached) = store
                .check_command(ctx.principal_uuid, command_id, &full_digest)
                .map_err(|c| (c, "command id check failed".to_owned()))?
            {
                return Ok(cached);
            }
            let mut session = store
                .state()
                .sessions
                .get(&thread_id)
                .cloned()
                .ok_or_else(|| (ErrorCode::NotFound, "group room not found".to_owned()))?;
            let SessionKind::GroupRoom {
                ref mut settings_revision,
                trigger_mode: ref mut mode_slot,
                lead_bot_id: ref mut lead_slot,
                history_visibility: ref mut vis_slot,
                archived: ref mut arch_slot,
                require_distinct_approver: ref mut distinct_slot,
                roster_revision,
                ref human_members,
                ref bot_participants,
                ..
            } = session.kind
            else {
                return Err((ErrorCode::NotFound, "thread is not a group room".to_owned()));
            };
            if find_member_role(human_members, &caller) != Some(RoomRole::Owner) {
                return Err((
                    ErrorCode::Forbidden,
                    "only room owners may update group room settings".to_owned(),
                ));
            }
            if *settings_revision != base_settings_revision {
                return Err((
                    ErrorCode::RevisionConflict,
                    "stale base_settings_revision".to_owned(),
                ));
            }
            if let Some(t) = title {
                if t.trim().is_empty() || t.chars().count() > 160 {
                    return Err((
                        ErrorCode::Malformed,
                        "group room title must be 1..=160 chars".to_owned(),
                    ));
                }
                session.title = t;
            }
            if let Some(m) = trigger_mode {
                *mode_slot = m;
            }
            if let Some(l) = lead_bot_id {
                *lead_slot = l;
            }
            if *mode_slot == RoomTriggerMode::LeadAuto {
                let Some(lead) = *lead_slot else {
                    return Err((
                        ErrorCode::Malformed,
                        "lead_bot_id is required when trigger_mode is lead_auto".to_owned(),
                    ));
                };
                if !bot_participants.iter().any(|b| b.bot_id == lead) {
                    return Err((
                        ErrorCode::Malformed,
                        "lead_bot_id must belong to bot_participants".to_owned(),
                    ));
                }
            }
            if let Some(next_vis) = history_visibility
                && next_vis == HistoryVisibilityMode::FullRoomHistory
                && *vis_slot != HistoryVisibilityMode::FullRoomHistory
            {
                if session.peer_tainted {
                    return Err((
                        ErrorCode::Forbidden,
                        "cannot widen history_visibility on peer_tainted room".to_owned(),
                    ));
                }
                let Some(aid) = approval_id else {
                    return Err((
                        ErrorCode::Forbidden,
                        "widening history_visibility requires approval_id (gate = widen_room_history)".to_owned(),
                    ));
                };
                let appr = store
                    .state()
                    .approvals
                    .get(&aid)
                    .ok_or_else(|| (ErrorCode::NotFound, "approval not found".to_owned()))?;
                if appr.state != synapse::somad::ApprovalState::Approved {
                    return Err((
                        ErrorCode::Forbidden,
                        "widen_room_history approval is not approved".to_owned(),
                    ));
                }
                if let Some(meta) = store.state().approval_meta.get(&aid) {
                    if meta
                        .bound_roster_revision
                        .is_some_and(|r| r != roster_revision)
                    {
                        return Err((
                            ErrorCode::ApprovalExpired,
                            "widen_room_history approval roster revision drifted".to_owned(),
                        ));
                    }
                    if meta.policy_generation != policy.policy_generation {
                        return Err((
                            ErrorCode::ApprovalExpired,
                            "widen_room_history approval policy generation drifted".to_owned(),
                        ));
                    }
                }
                *vis_slot = next_vis;
            } else if let Some(next_vis) = history_visibility {
                *vis_slot = next_vis;
            }
            if let Some(a) = archived {
                *arch_slot = a;
            }
            if let Some(d) = require_distinct_approver {
                *distinct_slot = d;
            }
            *settings_revision += 1;
            let new_settings_rev = *settings_revision;
            let new_mode = *mode_slot;
            let new_lead = *lead_slot;
            let new_vis = *vis_slot;
            let new_arch = *arch_slot;
            let event = SomadEvent::GroupRoomUpdated {
                session: session.clone(),
                settings_revision: new_settings_rev,
                trigger_mode: new_mode,
                lead_bot_id: new_lead,
                history_visibility: new_vis,
                archived: new_arch,
            };
            let live_obs = node.live_room_observers(thread_id).await;
            let live_presence = node.read_live_presence(thread_id).await;
            let queue = node.read_room_turn_queue(thread_id, policy.host_id).await;
            let roster =
                build_roster_view(policy, &session, &caller, &live_obs, live_presence, queue)
                    .ok_or_else(|| {
                        (
                            ErrorCode::Internal,
                            "failed to build room roster".to_owned(),
                        )
                    })?;
            let resp = SomadResponse::GroupRoom {
                session: session.clone(),
                roster,
            };
            store
                .update_group_room_session(
                    session,
                    event,
                    Some((ctx.principal_uuid, command_id, full_digest, resp.clone())),
                )
                .map_err(|c| (c, "failed to update group room".to_owned()))?;
            for evt in store.drain_broadcasts() {
                let _ = node.events_tx.send(evt);
            }
            Ok(resp)
        }
        SomadRequest::AddRoomMember {
            command_id,
            thread_id,
            base_roster_revision,
            member,
            role,
        } => {
            if member.kind != RoomPrincipalKind::Human {
                return Err((
                    ErrorCode::Malformed,
                    "member must be a human principal".to_owned(),
                ));
            }
            let mut store = node.store.write().await;
            if let Some(cached) = store
                .check_command(ctx.principal_uuid, command_id, &full_digest)
                .map_err(|c| (c, "command id check failed".to_owned()))?
            {
                return Ok(cached);
            }
            let mut session = store
                .state()
                .sessions
                .get(&thread_id)
                .cloned()
                .ok_or_else(|| (ErrorCode::NotFound, "group room not found".to_owned()))?;
            let join_seq = store.state().high_water + 1;
            let (new_rev, members_clone, bots_clone, added_id, new_viewer_ids) = {
                let SessionKind::GroupRoom {
                    workspace_id,
                    project_id,
                    ref mut roster_revision,
                    ref mut human_members,
                    ref mut bot_participants,
                    ..
                } = session.kind
                else {
                    return Err((ErrorCode::NotFound, "thread is not a group room".to_owned()));
                };
                if find_member_role(human_members, &caller) != Some(RoomRole::Owner) {
                    return Err((
                        ErrorCode::Forbidden,
                        "only room owners may add members".to_owned(),
                    ));
                }
                if *roster_revision != base_roster_revision {
                    return Err((
                        ErrorCode::RevisionConflict,
                        "stale base_roster_revision".to_owned(),
                    ));
                }
                let member_auth = principal_ref_to_auth(&member);
                if human_members
                    .iter()
                    .any(|m| principal_ref_to_auth(&m.principal) == member_auth)
                {
                    return Err((
                        ErrorCode::RevisionConflict,
                        "principal is already a room member".to_owned(),
                    ));
                }
                validate_member_admission(
                    policy,
                    workspace_id,
                    project_id,
                    &member_auth,
                    role,
                    bot_participants,
                )?;
                let added_id = crate::authz::canonical_viewer_id(policy.host_id, &member_auth);
                human_members.push(RoomHumanMember {
                    principal: member,
                    role,
                    join_sequence: join_seq,
                    added_by: caller_ref,
                    joined_at: crate::fs_util::now_timestamp(),
                });
                *roster_revision += 1;
                recompute_bot_room_tiers(
                    policy,
                    workspace_id,
                    human_members,
                    bot_participants,
                    &[],
                );
                let v_ids: BTreeSet<String> = human_members
                    .iter()
                    .map(|m| {
                        crate::authz::canonical_viewer_id(
                            policy.host_id,
                            &principal_ref_to_auth(&m.principal),
                        )
                    })
                    .collect();
                (
                    *roster_revision,
                    human_members.clone(),
                    bot_participants.clone(),
                    added_id,
                    v_ids,
                )
            };

            // Atomically cancel any in-flight or queued turn whose conf_audience does not cover V_new (`INV-PAIR-03`).
            let mut cancelled_turns = Vec::new();
            let remaining_queue = {
                let mut active = node.active_room_turns.lock().await;
                if let Some(map) = active.get_mut(&thread_id) {
                    let to_cancel: Vec<TurnId> = map
                        .iter()
                        .filter(|(_, t)| {
                            synapse::security_kernel::should_cancel_turn_on_join_kernel(
                                new_viewer_ids.is_subset(&t.conf_audience),
                            )
                        })
                        .map(|(tid, _)| *tid)
                        .collect();
                    for tid in to_cancel {
                        if let Some(turn) = map.remove(&tid) {
                            turn.cancel_token.cancel();
                            cancelled_turns.push(tid);
                        }
                    }
                    ordered_room_queue_views(map, policy.host_id)
                } else {
                    Vec::new()
                }
            };
            if !cancelled_turns.is_empty() {
                let mut failed = node.failed_turns.write().await;
                for tid in &cancelled_turns {
                    failed.insert(*tid);
                    let _ = node.thread_resync_tx.send((thread_id, *tid));
                }
            }

            let event = SomadEvent::GroupRoomRosterChanged {
                thread_id,
                roster_revision: new_rev,
                human_members: members_clone,
                bot_participants: bots_clone,
                added_principal_id: Some(added_id),
                removed_principal_id: None,
            };
            let live_obs = node.live_room_observers(thread_id).await;
            let live_presence = node.read_live_presence(thread_id).await;
            let roster = build_roster_view(
                policy,
                &session,
                &caller,
                &live_obs,
                live_presence,
                remaining_queue.clone(),
            )
            .ok_or_else(|| {
                (
                    ErrorCode::Internal,
                    "failed to build room roster".to_owned(),
                )
            })?;
            let resp = SomadResponse::RoomRoster { roster };
            let _seq = store
                .update_group_room_session(
                    session,
                    event,
                    Some((ctx.principal_uuid, command_id, full_digest, resp.clone())),
                )
                .map_err(|c| (c, "failed to add room member".to_owned()))?;
            for tid in cancelled_turns {
                let _ = store.append_room_event(
                    thread_id,
                    crate::store::StoredEvent::RoomTurnCancelled {
                        thread_id,
                        turn_id: tid,
                        reason: RoomTurnCancelReason::ScopeNarrowedOnMemberJoin,
                    },
                    SomadEvent::RoomTurnCancelled {
                        thread_id,
                        turn_id: tid,
                        reason: RoomTurnCancelReason::ScopeNarrowedOnMemberJoin,
                    },
                );
                let _ = store.append_room_event(
                    thread_id,
                    crate::store::StoredEvent::RoomTurnQueueUpdated {
                        thread_id,
                        queue: remaining_queue.clone(),
                    },
                    SomadEvent::RoomTurnQueueUpdated {
                        thread_id,
                        queue: remaining_queue.clone(),
                    },
                );
            }
            for evt in store.drain_broadcasts() {
                let _ = node.events_tx.send(evt);
            }
            Ok(resp)
        }
        SomadRequest::UpdateRoomMember {
            command_id,
            thread_id,
            base_roster_revision,
            principal,
            role,
        } => {
            let mut store = node.store.write().await;
            if let Some(cached) = store
                .check_command(ctx.principal_uuid, command_id, &full_digest)
                .map_err(|c| (c, "command id check failed".to_owned()))?
            {
                return Ok(cached);
            }
            let mut session = store
                .state()
                .sessions
                .get(&thread_id)
                .cloned()
                .ok_or_else(|| (ErrorCode::NotFound, "group room not found".to_owned()))?;
            let target_auth = principal_ref_to_auth(&principal);
            let event = {
                let SessionKind::GroupRoom {
                    workspace_id,
                    project_id,
                    ref mut roster_revision,
                    ref mut human_members,
                    ref mut bot_participants,
                    ..
                } = session.kind
                else {
                    return Err((ErrorCode::NotFound, "thread is not a group room".to_owned()));
                };
                if find_member_role(human_members, &caller) != Some(RoomRole::Owner) {
                    return Err((
                        ErrorCode::Forbidden,
                        "only room owners may update member roles".to_owned(),
                    ));
                }
                if *roster_revision != base_roster_revision {
                    return Err((
                        ErrorCode::RevisionConflict,
                        "stale base_roster_revision".to_owned(),
                    ));
                }
                let Some(entry) = human_members
                    .iter_mut()
                    .find(|m| principal_ref_to_auth(&m.principal) == target_auth)
                else {
                    return Err((ErrorCode::NotFound, "member not in room".to_owned()));
                };
                validate_member_admission(
                    policy,
                    workspace_id,
                    project_id,
                    &target_auth,
                    role,
                    bot_participants,
                )?;
                let old_role = entry.role;
                entry.role = role;
                if old_role == RoomRole::Owner
                    && role != RoomRole::Owner
                    && !human_members.iter().any(|m| m.role == RoomRole::Owner)
                {
                    return Err((
                        ErrorCode::Malformed,
                        "cannot leave group room with zero owners".to_owned(),
                    ));
                }
                *roster_revision += 1;
                recompute_bot_room_tiers(
                    policy,
                    workspace_id,
                    human_members,
                    bot_participants,
                    &[],
                );
                SomadEvent::GroupRoomRosterChanged {
                    thread_id,
                    roster_revision: *roster_revision,
                    human_members: human_members.clone(),
                    bot_participants: bot_participants.clone(),
                    added_principal_id: None,
                    removed_principal_id: None,
                }
            };
            let live_obs = node.live_room_observers(thread_id).await;
            let live_presence = node.read_live_presence(thread_id).await;
            let queue = node.read_room_turn_queue(thread_id, policy.host_id).await;
            let roster =
                build_roster_view(policy, &session, &caller, &live_obs, live_presence, queue)
                    .ok_or_else(|| {
                        (
                            ErrorCode::Internal,
                            "failed to build room roster".to_owned(),
                        )
                    })?;
            let resp = SomadResponse::RoomRoster { roster };
            store
                .update_group_room_session(
                    session,
                    event,
                    Some((ctx.principal_uuid, command_id, full_digest, resp.clone())),
                )
                .map_err(|c| (c, "failed to update room member".to_owned()))?;
            for evt in store.drain_broadcasts() {
                let _ = node.events_tx.send(evt);
            }
            Ok(resp)
        }
        SomadRequest::RemoveRoomMember {
            command_id,
            thread_id,
            base_roster_revision,
            principal,
        } => {
            let mut store = node.store.write().await;
            if let Some(cached) = store
                .check_command(ctx.principal_uuid, command_id, &full_digest)
                .map_err(|c| (c, "command id check failed".to_owned()))?
            {
                return Ok(cached);
            }
            let mut session = store
                .state()
                .sessions
                .get(&thread_id)
                .cloned()
                .ok_or_else(|| (ErrorCode::NotFound, "group room not found".to_owned()))?;
            let target_auth = principal_ref_to_auth(&principal);
            let removed_canonical = crate::authz::canonical_viewer_id(policy.host_id, &target_auth);
            let event = {
                let SessionKind::GroupRoom {
                    workspace_id,
                    ref mut roster_revision,
                    ref mut human_members,
                    ref mut bot_participants,
                    ..
                } = session.kind
                else {
                    return Err((ErrorCode::NotFound, "thread is not a group room".to_owned()));
                };
                let caller_role = find_member_role(human_members, &caller);
                if caller != target_auth && caller_role != Some(RoomRole::Owner) {
                    return Err((
                        ErrorCode::Forbidden,
                        "only room owners or the member themselves may remove a member".to_owned(),
                    ));
                }
                if *roster_revision != base_roster_revision {
                    return Err((
                        ErrorCode::RevisionConflict,
                        "stale base_roster_revision".to_owned(),
                    ));
                }
                let before_len = human_members.len();
                human_members.retain(|m| principal_ref_to_auth(&m.principal) != target_auth);
                if human_members.len() == before_len {
                    return Err((ErrorCode::NotFound, "member not in room".to_owned()));
                }
                if !human_members.is_empty()
                    && !human_members.iter().any(|m| m.role == RoomRole::Owner)
                {
                    return Err((
                        ErrorCode::Malformed,
                        "cannot leave group room with zero owners".to_owned(),
                    ));
                }
                *roster_revision += 1;
                recompute_bot_room_tiers(
                    policy,
                    workspace_id,
                    human_members,
                    bot_participants,
                    &[],
                );
                SomadEvent::GroupRoomRosterChanged {
                    thread_id,
                    roster_revision: *roster_revision,
                    human_members: human_members.clone(),
                    bot_participants: bot_participants.clone(),
                    added_principal_id: None,
                    removed_principal_id: Some(removed_canonical.clone()),
                }
            };
            // Cancel active turns initiated by removed member & clear presence.
            let mut cancelled_turns = Vec::new();
            let remaining_queue = {
                let mut active = node.active_room_turns.lock().await;
                if let Some(map) = active.get_mut(&thread_id) {
                    let to_cancel: Vec<TurnId> = map
                        .iter()
                        .filter(|(_, t)| {
                            synapse::security_kernel::should_cancel_turn_on_member_remove_kernel(
                                t.initiator == target_auth,
                            )
                        })
                        .map(|(tid, _)| *tid)
                        .collect();
                    for tid in to_cancel {
                        if let Some(turn) = map.remove(&tid) {
                            turn.cancel_token.cancel();
                            cancelled_turns.push(tid);
                        }
                    }
                    ordered_room_queue_views(map, policy.host_id)
                } else {
                    Vec::new()
                }
            };
            if !cancelled_turns.is_empty() {
                let mut failed = node.failed_turns.write().await;
                for tid in &cancelled_turns {
                    failed.insert(*tid);
                    let _ = node.thread_resync_tx.send((thread_id, *tid));
                }
            }
            node.clear_room_presence(thread_id, &removed_canonical)
                .await;
            let _ = node.resync_tx.send((
                target_auth.id,
                synapse::replay::ResyncReason::VisibilityRevoked,
            ));

            let live_obs = node.live_room_observers(thread_id).await;
            let live_presence = node.read_live_presence(thread_id).await;
            let roster = build_roster_view(
                policy,
                &session,
                &caller,
                &live_obs,
                live_presence,
                remaining_queue.clone(),
            )
            .ok_or_else(|| {
                (
                    ErrorCode::Internal,
                    "failed to build room roster".to_owned(),
                )
            })?;
            let resp = SomadResponse::RoomRoster { roster };
            let _seq = store
                .update_group_room_session(
                    session,
                    event,
                    Some((ctx.principal_uuid, command_id, full_digest, resp.clone())),
                )
                .map_err(|c| (c, "failed to remove room member".to_owned()))?;
            for tid in cancelled_turns {
                let _ = store.append_room_event(
                    thread_id,
                    crate::store::StoredEvent::RoomTurnCancelled {
                        thread_id,
                        turn_id: tid,
                        reason: RoomTurnCancelReason::MemberRemoved,
                    },
                    SomadEvent::RoomTurnCancelled {
                        thread_id,
                        turn_id: tid,
                        reason: RoomTurnCancelReason::MemberRemoved,
                    },
                );
                let _ = store.append_room_event(
                    thread_id,
                    crate::store::StoredEvent::RoomTurnQueueUpdated {
                        thread_id,
                        queue: remaining_queue.clone(),
                    },
                    SomadEvent::RoomTurnQueueUpdated {
                        thread_id,
                        queue: remaining_queue.clone(),
                    },
                );
            }
            for evt in store.drain_broadcasts() {
                let _ = node.events_tx.send(evt);
            }
            Ok(resp)
        }
        SomadRequest::AddRoomBot {
            command_id,
            thread_id,
            base_roster_revision,
            bot_id,
        } => {
            let mut store = node.store.write().await;
            if let Some(cached) = store
                .check_command(ctx.principal_uuid, command_id, &full_digest)
                .map_err(|c| (c, "command id check failed".to_owned()))?
            {
                return Ok(cached);
            }
            let mut session = store
                .state()
                .sessions
                .get(&thread_id)
                .cloned()
                .ok_or_else(|| (ErrorCode::NotFound, "group room not found".to_owned()))?;
            let event = {
                let SessionKind::GroupRoom {
                    workspace_id,
                    project_id,
                    ref mut roster_revision,
                    ref human_members,
                    ref mut bot_participants,
                    ..
                } = session.kind
                else {
                    return Err((ErrorCode::NotFound, "thread is not a group room".to_owned()));
                };
                if find_member_role(human_members, &caller) != Some(RoomRole::Owner) {
                    return Err((
                        ErrorCode::Forbidden,
                        "only room owners may add bots".to_owned(),
                    ));
                }
                if *roster_revision != base_roster_revision {
                    return Err((
                        ErrorCode::RevisionConflict,
                        "stale base_roster_revision".to_owned(),
                    ));
                }
                if bot_participants.iter().any(|b| b.bot_id == bot_id) {
                    return Err((
                        ErrorCode::RevisionConflict,
                        "bot is already in room".to_owned(),
                    ));
                }
                let bm = resolve_bot_member(policy, bot_id, caller_ref)?;
                for m in human_members {
                    validate_member_admission(
                        policy,
                        workspace_id,
                        project_id,
                        &principal_ref_to_auth(&m.principal),
                        m.role,
                        std::slice::from_ref(&bm),
                    )?;
                }
                bot_participants.push(bm);
                *roster_revision += 1;
                recompute_bot_room_tiers(
                    policy,
                    workspace_id,
                    human_members,
                    bot_participants,
                    &[],
                );
                SomadEvent::GroupRoomRosterChanged {
                    thread_id,
                    roster_revision: *roster_revision,
                    human_members: human_members.clone(),
                    bot_participants: bot_participants.clone(),
                    added_principal_id: Some(format!("bot:{bot_id}")),
                    removed_principal_id: None,
                }
            };
            let live_obs = node.live_room_observers(thread_id).await;
            let live_presence = node.read_live_presence(thread_id).await;
            let queue = node.read_room_turn_queue(thread_id, policy.host_id).await;
            let roster =
                build_roster_view(policy, &session, &caller, &live_obs, live_presence, queue)
                    .ok_or_else(|| {
                        (
                            ErrorCode::Internal,
                            "failed to build room roster".to_owned(),
                        )
                    })?;
            let resp = SomadResponse::RoomRoster { roster };
            store
                .update_group_room_session(
                    session,
                    event,
                    Some((ctx.principal_uuid, command_id, full_digest, resp.clone())),
                )
                .map_err(|c| (c, "failed to add room bot".to_owned()))?;
            for evt in store.drain_broadcasts() {
                let _ = node.events_tx.send(evt);
            }
            Ok(resp)
        }
        SomadRequest::RemoveRoomBot {
            command_id,
            thread_id,
            base_roster_revision,
            bot_id,
        } => {
            let mut store = node.store.write().await;
            if let Some(cached) = store
                .check_command(ctx.principal_uuid, command_id, &full_digest)
                .map_err(|c| (c, "command id check failed".to_owned()))?
            {
                return Ok(cached);
            }
            let mut session = store
                .state()
                .sessions
                .get(&thread_id)
                .cloned()
                .ok_or_else(|| (ErrorCode::NotFound, "group room not found".to_owned()))?;
            let (event, updated_settings) = {
                let SessionKind::GroupRoom {
                    workspace_id,
                    ref mut roster_revision,
                    ref mut settings_revision,
                    ref human_members,
                    ref mut bot_participants,
                    ref mut lead_bot_id,
                    ref mut trigger_mode,
                    history_visibility,
                    archived,
                    ..
                } = session.kind
                else {
                    return Err((ErrorCode::NotFound, "thread is not a group room".to_owned()));
                };
                if find_member_role(human_members, &caller) != Some(RoomRole::Owner) {
                    return Err((
                        ErrorCode::Forbidden,
                        "only room owners may remove bots".to_owned(),
                    ));
                }
                if *roster_revision != base_roster_revision {
                    return Err((
                        ErrorCode::RevisionConflict,
                        "stale base_roster_revision".to_owned(),
                    ));
                }
                let before_len = bot_participants.len();
                bot_participants.retain(|b| b.bot_id != bot_id);
                if bot_participants.len() == before_len {
                    return Err((ErrorCode::NotFound, "bot not in room".to_owned()));
                }
                let lead_changed = if *lead_bot_id == Some(bot_id) {
                    *lead_bot_id = None;
                    *trigger_mode = RoomTriggerMode::MentionOnly;
                    *settings_revision += 1;
                    Some((
                        *settings_revision,
                        *trigger_mode,
                        *lead_bot_id,
                        history_visibility,
                        archived,
                    ))
                } else {
                    None
                };
                *roster_revision += 1;
                recompute_bot_room_tiers(
                    policy,
                    workspace_id,
                    human_members,
                    bot_participants,
                    &[],
                );
                let ev = SomadEvent::GroupRoomRosterChanged {
                    thread_id,
                    roster_revision: *roster_revision,
                    human_members: human_members.clone(),
                    bot_participants: bot_participants.clone(),
                    added_principal_id: None,
                    removed_principal_id: Some(format!("bot:{bot_id}")),
                };
                (ev, lead_changed)
            };
            let live_obs = node.live_room_observers(thread_id).await;
            let live_presence = node.read_live_presence(thread_id).await;
            let queue = node.read_room_turn_queue(thread_id, policy.host_id).await;
            let roster =
                build_roster_view(policy, &session, &caller, &live_obs, live_presence, queue)
                    .ok_or_else(|| {
                        (
                            ErrorCode::Internal,
                            "failed to build room roster".to_owned(),
                        )
                    })?;
            let resp = SomadResponse::RoomRoster { roster };
            store
                .update_group_room_session(
                    session.clone(),
                    event,
                    Some((ctx.principal_uuid, command_id, full_digest, resp.clone())),
                )
                .map_err(|c| (c, "failed to remove room bot".to_owned()))?;
            if let Some((settings_rev, trig, lead, vis, arch)) = updated_settings {
                let _ = store.append_room_event(
                    thread_id,
                    crate::store::StoredEvent::SessionUpdated(session.clone()),
                    SomadEvent::GroupRoomUpdated {
                        session,
                        settings_revision: settings_rev,
                        trigger_mode: trig,
                        lead_bot_id: lead,
                        history_visibility: vis,
                        archived: arch,
                    },
                );
            }
            for evt in store.drain_broadcasts() {
                let _ = node.events_tx.send(evt);
            }
            Ok(resp)
        }
        SomadRequest::GetRoomRoster { thread_id } => {
            let store = node.store.read().await;
            let session = store
                .state()
                .sessions
                .get(&thread_id)
                .cloned()
                .ok_or_else(|| (ErrorCode::NotFound, "group room not found".to_owned()))?;
            let SessionKind::GroupRoom {
                ref human_members, ..
            } = session.kind
            else {
                return Err((ErrorCode::NotFound, "thread is not a group room".to_owned()));
            };
            if find_member_role(human_members, &caller).is_none() {
                return Err((ErrorCode::NotFound, "group room not found".to_owned()));
            }
            drop(store);
            let live_obs = node.live_room_observers(thread_id).await;
            let live_presence = node.read_live_presence(thread_id).await;
            let queue = node.read_room_turn_queue(thread_id, policy.host_id).await;
            let roster =
                build_roster_view(policy, &session, &caller, &live_obs, live_presence, queue)
                    .ok_or_else(|| {
                        (
                            ErrorCode::Internal,
                            "failed to build room roster".to_owned(),
                        )
                    })?;
            Ok(SomadResponse::RoomRoster { roster })
        }
        SomadRequest::SetRoomPresence {
            thread_id,
            activity,
        } => {
            let store = node.store.read().await;
            let session = store
                .state()
                .sessions
                .get(&thread_id)
                .ok_or_else(|| (ErrorCode::NotFound, "group room not found".to_owned()))?;
            let SessionKind::GroupRoom {
                ref human_members,
                archived,
                ..
            } = session.kind
            else {
                return Err((ErrorCode::NotFound, "thread is not a group room".to_owned()));
            };
            if find_member_role(human_members, &caller).is_none() {
                return Err((ErrorCode::NotFound, "group room not found".to_owned()));
            }
            if archived {
                return Err((ErrorCode::Forbidden, "group room is archived".to_owned()));
            }
            drop(store);

            let principal_id = crate::authz::canonical_viewer_id(policy.host_id, &caller);
            let ttl_ms = if activity == RoomPresenceActivity::Idle {
                0
            } else {
                ROOM_PRESENCE_TTL_MS
            };
            {
                let mut guard = node.room_presence.write().await;
                if activity == RoomPresenceActivity::Idle {
                    if let Some(m) = guard.get_mut(&thread_id) {
                        m.remove(&principal_id);
                    }
                    if guard.get(&thread_id).is_some_and(BTreeMap::is_empty) {
                        guard.remove(&thread_id);
                    }
                } else {
                    let expires_at =
                        tokio::time::Instant::now() + std::time::Duration::from_millis(ttl_ms);
                    guard
                        .entry(thread_id)
                        .or_default()
                        .insert(principal_id.clone(), (activity, expires_at, owner_conn_id));
                }
            }
            let _ = node.room_presence_tx.send(RoomPresenceFrame {
                thread_id,
                principal_id,
                activity,
                expires_in_ms: ttl_ms,
            });
            Ok(SomadResponse::RoomPresenceAck {
                thread_id,
                expires_in_ms: ttl_ms,
            })
        }
        _ => Err((ErrorCode::Malformed, "not a group room request".to_owned())),
    }
}
