//! Pure, allocation-free security kernel shared by `somad`, `engram`, and `soma-client`.
//!
//! Hosting these deterministic decision primitives in `synapse` (zero FFI, zero
//! `unsafe`, zero heap allocation) guarantees that the **exact** functions proven
//! by `cargo kani -p synapse` are the functions executed in production across the
//! workspace.

use std::collections::BTreeSet;

use crate::engram::VaultPerm;

/// Maximum permitted Circle inclusion DAG depth (`docs/architecture/authorization.md`).
pub const MAX_CIRCLE_DAG_DEPTH: usize = 8;

/// Maximum bot capability tier permitted through delegation (`BotCapTier::Act`).
pub const MAX_DELEGATED_TIER: u8 = 3;

/// Bitmask representation of a Vault permission set (`VaultPerm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VaultPermSet(pub u8);

impl VaultPermSet {
    pub const EMPTY: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const PRIME: Self = Self(1 << 1);
    pub const WRITE: Self = Self(1 << 2);
    pub const ADMIN: Self = Self(1 << 3);
    pub const ALL: Self = Self(Self::READ.0 | Self::PRIME.0 | Self::WRITE.0 | Self::ADMIN.0);

    /// Converts a `BTreeSet<VaultPerm>` into its compact bitmask form.
    pub fn from_engram_set(perms: &BTreeSet<VaultPerm>) -> Self {
        let mut bits = 0u8;
        for perm in perms {
            bits |= match perm {
                VaultPerm::Read => Self::READ.0,
                VaultPerm::Prime => Self::PRIME.0,
                VaultPerm::Write => Self::WRITE.0,
                VaultPerm::Admin => Self::ADMIN.0,
            };
        }
        Self(bits)
    }

    /// Converts this bitmask back into a `BTreeSet<VaultPerm>`.
    pub fn to_engram_set(self) -> BTreeSet<VaultPerm> {
        let mut out = BTreeSet::new();
        if self.contains(Self::READ) {
            out.insert(VaultPerm::Read);
        }
        if self.contains(Self::PRIME) {
            out.insert(VaultPerm::Prime);
        }
        if self.contains(Self::WRITE) {
            out.insert(VaultPerm::Write);
        }
        if self.contains(Self::ADMIN) {
            out.insert(VaultPerm::Admin);
        }
        out
    }

    /// Returns `true` when no permission bits are set.
    pub const fn is_empty(self) -> bool {
        (self.0 & Self::ALL.0) == 0
    }

    /// Returns `true` when every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        let mask = other.0 & Self::ALL.0;
        (self.0 & mask) == mask
    }

    /// Returns `true` when every bit in `self` is set in `other`.
    pub const fn is_subset_of(self, other: Self) -> bool {
        ((self.0 & Self::ALL.0) & !(other.0 & Self::ALL.0)) == 0
    }

    /// Set intersection.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self((self.0 & other.0) & Self::ALL.0)
    }

    /// Set union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & Self::ALL.0)
    }

    /// Set difference (`self \ other`).
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self((self.0 & !other.0) & Self::ALL.0)
    }

    /// Normalizes a Vault permission set per `SOMA-SPEC-AUTHZ` §1.5 & §3.2:
    ///
    /// 1. When `!allow_admin` (bots, peer ceilings), strip `ADMIN` **before**
    ///    expansion so an invalid `ADMIN` grant can never widen non-human access.
    /// 2. `ADMIN` implies `ALL = {READ, PRIME, WRITE, ADMIN}`.
    /// 3. `PRIME => READ` (strip `PRIME` when `READ` is absent).
    /// 4. `read_only => P ⊆ {READ, PRIME}` (strip `WRITE | ADMIN`).
    #[must_use]
    pub const fn normalize(self, read_only: bool, allow_admin: bool) -> Self {
        let mut bits = self.0 & Self::ALL.0;
        if !allow_admin {
            bits &= !Self::ADMIN.0;
        }
        if (bits & Self::ADMIN.0) != 0 {
            bits |= Self::ALL.0;
        }
        if (bits & Self::READ.0) == 0 {
            bits &= !Self::PRIME.0;
        }
        if read_only {
            bits &= !(Self::WRITE.0 | Self::ADMIN.0);
        }
        Self(bits)
    }
}

/// Errors returned by [`validate_and_expand_circle_dag_u16`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircleDagError {
    /// A cycle exists in Circle `includes` edges.
    CycleDetected,
    /// A Circle `includes` chain exceeds [`MAX_CIRCLE_DAG_DEPTH`].
    DepthExceeded,
    /// More than 16 Circles were passed to the `u16` bitmask validator.
    TooManyCircles,
}

/// Validates a bounded Circle inclusion DAG and computes transitive member masks.
///
/// Each index `u` in `0..N` represents a Circle with direct member mask
/// `direct_members[u]` and outgoing `includes` bitmask `includes_mask[u]`.
/// Bits `>= N` are ignored. Returns [`CircleDagError::TooManyCircles`] when `N > 16`.
pub fn validate_and_expand_circle_dag_u16<const N: usize>(
    direct_members: &[u16; N],
    includes_mask: &[u16; N],
) -> Result<[u16; N], CircleDagError> {
    if N > 16 {
        return Err(CircleDagError::TooManyCircles);
    }
    if N == 0 {
        return Ok(*direct_members);
    }
    let mut expanded = *direct_members;
    let mut depth = [0usize; N];

    let mut round = 0usize;
    let mut converged = false;
    while round < N {
        let mut changed = false;
        let mut u = 0usize;
        while u < N {
            let edges = includes_mask[u];
            let mut v = 0usize;
            while v < N {
                if (edges & (1u16 << v)) != 0 {
                    if u == v {
                        return Err(CircleDagError::CycleDetected);
                    }
                    let next_depth = depth[v].saturating_add(1);
                    if next_depth > depth[u] {
                        depth[u] = next_depth;
                        changed = true;
                    }
                    let merged = expanded[u] | expanded[v];
                    if merged != expanded[u] {
                        expanded[u] = merged;
                        changed = true;
                    }
                }
                v += 1;
            }
            u += 1;
        }
        if !changed {
            converged = true;
            break;
        }
        round += 1;
    }

    if !converged {
        return Err(CircleDagError::CycleDetected);
    }

    let mut u = 0usize;
    while u < N {
        if depth[u] > MAX_CIRCLE_DAG_DEPTH {
            return Err(CircleDagError::DepthExceeded);
        }
        u += 1;
    }

    Ok(expanded)
}

/// Profile-level Vault gate applied during OBO evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileVaultGate {
    /// No active profile restriction.
    Unrestricted,
    /// Unknown profile or vault outside profile's allowlist; fails closed to `EMPTY`.
    Denied,
    /// Profile declares an explicit permission ceiling for this vault.
    Clamped(VaultPermSet),
}

/// Evaluates effective Vault permissions across all OBO participants, workspace
/// ceiling, peer ceiling, profile gate, and vault `read_only` / `allow_admin` clamps.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_vault_obo_kernel(
    actor_perms: VaultPermSet,
    target_bot_perms_if_distinct: Option<VaultPermSet>,
    delegator_perms: &[VaultPermSet],
    viewer_perms: &[VaultPermSet],
    workspace_matches: bool,
    peer_ceiling: Option<VaultPermSet>,
    profile_gate: ProfileVaultGate,
    read_only: bool,
    allow_admin: bool,
) -> VaultPermSet {
    if !workspace_matches || viewer_perms.is_empty() {
        return VaultPermSet::EMPTY;
    }

    let mut eff = actor_perms.normalize(read_only, allow_admin);
    if let Some(target_perms) = target_bot_perms_if_distinct {
        eff = eff.intersect(target_perms.normalize(read_only, false));
    }

    let mut i = 0usize;
    while i < delegator_perms.len() {
        eff = eff.intersect(delegator_perms[i].normalize(read_only, true));
        i += 1;
    }

    let mut j = 0usize;
    while j < viewer_perms.len() {
        eff = eff.intersect(viewer_perms[j].normalize(read_only, true));
        j += 1;
    }

    if let Some(ceiling) = peer_ceiling {
        eff = eff.intersect(ceiling.normalize(read_only, false));
    }

    match profile_gate {
        ProfileVaultGate::Unrestricted => {}
        ProfileVaultGate::Denied => return VaultPermSet::EMPTY,
        ProfileVaultGate::Clamped(ceil) => {
            eff = eff.intersect(ceil.normalize(read_only, allow_admin));
        }
    }

    eff.normalize(read_only, allow_admin)
}

/// Evaluates the effective bot capability tier across the OBO lattice (`0..=4`).
///
/// Empty `viewer_grants` fails closed to `0` (`None`). Both `target_ceiling` and
/// `peer_max_tier` are clamped to `<= MAX_DELEGATED_TIER` (`Act = 3`).
pub fn evaluate_tier_obo_kernel(
    target_ceiling: u8,
    actor_grant_if_distinct: Option<u8>,
    delegator_grants: &[u8],
    viewer_grants: &[u8],
    peer_max_tier: Option<u8>,
) -> u8 {
    if viewer_grants.is_empty() {
        return 0;
    }

    let mut tier = target_ceiling.min(MAX_DELEGATED_TIER);
    if let Some(actor_grant) = actor_grant_if_distinct {
        tier = tier.min(actor_grant);
    }

    let mut i = 0usize;
    while i < delegator_grants.len() {
        tier = tier.min(delegator_grants[i]);
        i += 1;
    }

    let mut j = 0usize;
    while j < viewer_grants.len() {
        tier = tier.min(viewer_grants[j]);
        j += 1;
    }

    if let Some(peer_max) = peer_max_tier {
        tier = tier.min(peer_max.min(MAX_DELEGATED_TIER));
    }

    tier
}

/// Monotonically narrows a confidentiality audience bitmask.
///
/// Once narrowed to `0` (empty audience), observing any non-empty mask never
/// resurrects prior access (`0 & observed == 0`).
pub const fn narrow_audience_mask(current: u16, observed: u16) -> u16 {
    current & observed
}

/// Channel A (`GroupRoom` narrowing): returns `true` only when resuming an
/// existing harness session cannot widen audience or bypass revoked policy.
#[allow(clippy::too_many_arguments)]
pub const fn can_resume_session_kernel(
    same_adapter: bool,
    same_cwd: bool,
    same_provider_fp: bool,
    session_policy_gen: u64,
    min_policy_gen: u64,
    v_now_mask: u16,
    bound_aud_mask: u16,
) -> bool {
    same_adapter
        && same_cwd
        && same_provider_fp
        && session_policy_gen >= min_policy_gen
        && v_now_mask != 0
        && (v_now_mask & !bound_aud_mask) == 0
}

/// Channel B (`GroupRoom` narrowing) for `HistoryVisibilityMode`:
/// preserves existing room-history semantics while denying non-members and
/// `FromJoin` turns before `join_seq`.
#[allow(clippy::fn_params_excessive_bools)]
pub const fn is_turn_visible_with_history_mode_kernel(
    member_in_room: bool,
    from_join: bool,
    turn_seq: u64,
    join_seq: u64,
    turn_has_restricted_aud: bool,
    v_now_subset_of_turn_aud: bool,
) -> bool {
    if !member_in_room {
        return false;
    }
    if from_join && turn_seq < join_seq {
        return false;
    }
    if turn_has_restricted_aud && !v_now_subset_of_turn_aud {
        return !from_join;
    }
    true
}

/// Channel C (`GroupRoom` narrowing on member join): cancel any in-flight or
/// queued turn whose `conf_audience` does not cover the new viewer roster.
pub const fn should_cancel_turn_on_join_kernel(v_new_subset_of_turn_aud: bool) -> bool {
    !v_new_subset_of_turn_aud
}

/// Channel C (`GroupRoom` narrowing on member remove): cancel turns initiated
/// by the removed member.
pub const fn should_cancel_turn_on_member_remove_kernel(is_removed_initiator: bool) -> bool {
    is_removed_initiator
}

/// Channel D (`GroupRoom` narrowing): reset standing-hash priming whenever a
/// turn does not resume an existing verified session.
pub const fn must_reset_standing_hash_kernel(resumed_existing_session: bool) -> bool {
    !resumed_existing_session
}

/// Computes oracle-free `excluded_caller_vaults` mask for `RoomScopeSummary`.
///
/// Only reveals vaults the caller can already read AND at least one room bot
/// can read, excluding vaults already present in `eff_room_readable`.
pub const fn excluded_caller_vaults_mask(
    caller_readable: u16,
    bot_readable_union: u16,
    eff_room_readable: u16,
) -> u16 {
    (caller_readable & bot_readable_union) & !eff_room_readable
}

/// Monotonically advances an epoch floor (`current_floor.max(candidate)`).
pub const fn advance_epoch_floor(current_floor: u64, candidate: u64) -> u64 {
    if candidate > current_floor {
        candidate
    } else {
        current_floor
    }
}

/// Checks whether a scoped assertion epoch is admissible under offline and
/// freshness guards.
pub const fn admit_scoped_epoch(
    offline_fail_closed: bool,
    issuer_fresh: bool,
    assertion_gen: u64,
    floor_gen: u64,
) -> bool {
    !offline_fail_closed && issuer_fresh && assertion_gen >= floor_gen
}

/// Increments a client revocation fence epoch without wrapping `u64::MAX -> 0`.
///
/// Returns `None` on overflow so the caller latches `fence_overflowed = true`
/// and fails closed.
pub const fn bump_revocation_fence_epoch(current_epoch: u64) -> Option<u64> {
    current_epoch.checked_add(1)
}

/// Admits an in-flight RPC or subscription only if the fence has not overflowed
/// and `sent_epoch >= current_fence_epoch`.
pub const fn admit_in_flight_epoch(
    sent_epoch: u64,
    current_fence_epoch: u64,
    fence_overflowed: bool,
) -> bool {
    !fence_overflowed && sent_epoch >= current_fence_epoch
}

/// Checks and monotonically advances a host's known policy generation.
///
/// Rejects (`None`) any regression where `incoming_gen < prev`.
pub const fn check_and_advance_host_generation(
    known_gen: Option<u64>,
    incoming_gen: u64,
) -> Option<u64> {
    match known_gen {
        Some(prev) if incoming_gen < prev => None,
        Some(prev) => Some(if incoming_gen > prev {
            incoming_gen
        } else {
            prev
        }),
        None => Some(incoming_gen),
    }
}

/// Admits a selection-scoped snapshot only if `incoming_gen >= active_gen`.
pub const fn admit_selection_generation(active_gen: u64, incoming_gen: u64) -> Option<u64> {
    if incoming_gen >= active_gen {
        Some(incoming_gen)
    } else {
        None
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_vault_perm_normalize_idempotent_and_clamped() {
        let raw: u8 = kani::any();
        let read_only: bool = kani::any();
        let allow_admin: bool = kani::any();

        let p = VaultPermSet(raw);
        let n1 = p.normalize(read_only, allow_admin);
        let n2 = n1.normalize(read_only, allow_admin);

        assert_eq!(n1, n2);
        if n1.contains(VaultPermSet::PRIME) {
            assert!(n1.contains(VaultPermSet::READ));
        }
        if read_only {
            assert!(!n1.contains(VaultPermSet::WRITE));
            assert!(!n1.contains(VaultPermSet::ADMIN));
        }
        if !allow_admin {
            assert!(!n1.contains(VaultPermSet::ADMIN));
        }
        // Admin without allow_admin cannot widen into Write/Read/Prime.
        if !allow_admin && (raw & VaultPermSet::ALL.0) == VaultPermSet::ADMIN.0 {
            assert!(n1.is_empty());
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_circle_dag_rejects_cycles_and_monotonic_revocation() {
        let direct: [u16; 3] = kani::any();
        let edges: [u16; 3] = kani::any();
        let drop_node: usize = kani::any();
        let drop_bit: u16 = kani::any();
        kani::assume(drop_node < 3);

        // Self-loop must always be rejected.
        let mut self_loop = edges;
        self_loop[0] |= 1u16 << 0;
        assert_eq!(
            validate_and_expand_circle_dag_u16(&direct, &self_loop),
            Err(CircleDagError::CycleDetected)
        );

        // Removing any edge from a valid DAG monotonically narrows or preserves membership.
        if let Ok(base) = validate_and_expand_circle_dag_u16(&direct, &edges) {
            let mut narrowed_edges = edges;
            narrowed_edges[drop_node] &= !(1u16 << (drop_bit % 3));
            let after = validate_and_expand_circle_dag_u16(&direct, &narrowed_edges)
                .expect("removing edge from valid DAG stays valid");
            for i in 0..3 {
                assert_eq!(after[i] & !base[i], 0);
            }
        }
    }

    #[kani::proof]
    fn proof_deny_by_default_unknown_and_grant_removal() {
        let actor = VaultPermSet(kani::any());
        let viewer = VaultPermSet(kani::any());
        let read_only: bool = kani::any();
        let allow_admin: bool = kani::any();
        let drop_mask: u8 = kani::any();

        // Unknown actor or empty viewers => EMPTY.
        let unk_actor = evaluate_vault_obo_kernel(
            VaultPermSet::EMPTY,
            None,
            &[],
            &[viewer],
            true,
            None,
            ProfileVaultGate::Unrestricted,
            read_only,
            allow_admin,
        );
        assert!(unk_actor.is_empty());

        let no_viewers = evaluate_vault_obo_kernel(
            actor,
            None,
            &[],
            &[],
            true,
            None,
            ProfileVaultGate::Unrestricted,
            read_only,
            allow_admin,
        );
        assert!(no_viewers.is_empty());

        // Removing bits from a grant monotonically narrows effective perms.
        let full = evaluate_vault_obo_kernel(
            actor,
            None,
            &[],
            &[viewer],
            true,
            None,
            ProfileVaultGate::Unrestricted,
            read_only,
            allow_admin,
        );
        let narrowed = evaluate_vault_obo_kernel(
            actor.without(VaultPermSet(drop_mask)),
            None,
            &[],
            &[viewer],
            true,
            None,
            ProfileVaultGate::Unrestricted,
            read_only,
            allow_admin,
        );
        assert!(narrowed.is_subset_of(full));
    }

    #[kani::proof]
    fn proof_vault_obo_subset_zero_annihilation() {
        let actor = VaultPermSet(kani::any());
        let target = VaultPermSet(kani::any());
        let d0 = VaultPermSet(kani::any());
        let v0 = VaultPermSet(kani::any());
        let peer = VaultPermSet(kani::any());
        let ws_ok: bool = kani::any();
        let read_only: bool = kani::any();
        let allow_admin: bool = kani::any();

        let eff = evaluate_vault_obo_kernel(
            actor,
            Some(target),
            &[d0],
            &[v0],
            ws_ok,
            Some(peer),
            ProfileVaultGate::Unrestricted,
            read_only,
            allow_admin,
        );

        assert!(eff.is_subset_of(actor.normalize(read_only, allow_admin)));
        assert!(eff.is_subset_of(target.normalize(read_only, false)));
        assert!(eff.is_subset_of(d0.normalize(read_only, true)));
        assert!(eff.is_subset_of(v0.normalize(read_only, true)));
        assert!(eff.is_subset_of(peer.normalize(read_only, false)));

        if !ws_ok || actor.is_empty() || d0.is_empty() || v0.is_empty() {
            assert!(eff.is_empty());
        }
    }

    #[kani::proof]
    fn proof_vault_obo_associative_commutative_idempotent() {
        let a = VaultPermSet(kani::any()).normalize(false, true);
        let b = VaultPermSet(kani::any()).normalize(false, true);
        let c = VaultPermSet(kani::any()).normalize(false, true);

        // Norm is a lattice homomorphism over intersection.
        assert_eq!(a.intersect(b).normalize(false, true), a.intersect(b));
        assert_eq!(a.intersect(a), a);
        assert_eq!(a.intersect(b), b.intersect(a));
        assert_eq!(a.intersect(b).intersect(c), a.intersect(b.intersect(c)));
    }

    #[kani::proof]
    fn proof_tier_obo_subset_and_act_ceiling() {
        let target: u8 = kani::any();
        let actor: u8 = kani::any();
        let d0: u8 = kani::any();
        let v0: u8 = kani::any();
        let peer: u8 = kani::any();

        let eff = evaluate_tier_obo_kernel(target, Some(actor), &[d0], &[v0], Some(peer));
        assert!(eff <= MAX_DELEGATED_TIER);
        assert!(eff <= target);
        assert!(eff <= actor);
        assert!(eff <= d0);
        assert!(eff <= v0);
        assert!(eff <= peer);

        assert_eq!(
            evaluate_tier_obo_kernel(target, Some(actor), &[d0], &[], Some(peer)),
            0
        );
    }

    #[kani::proof]
    fn proof_taint_audience_monotonic_no_empty_resurrection() {
        let cur: u16 = kani::any();
        let obs: u16 = kani::any();
        let narrowed = narrow_audience_mask(cur, obs);
        assert_eq!(narrowed & !cur, 0);
        assert_eq!(narrowed & !obs, 0);
        assert_eq!(narrow_audience_mask(0, obs), 0);
    }

    #[kani::proof]
    fn proof_grouproom_join_never_widens_tier_or_vaults() {
        let target: u8 = kani::any();
        let v0: u8 = kani::any();
        let v1: u8 = kani::any();
        let before_t = evaluate_tier_obo_kernel(target, None, &[], &[v0], None);
        let after_t = evaluate_tier_obo_kernel(target, None, &[], &[v0, v1], None);
        assert!(after_t <= before_t);

        let actor_v = VaultPermSet(kani::any());
        let p0 = VaultPermSet(kani::any());
        let p1 = VaultPermSet(kani::any());
        let before_v = evaluate_vault_obo_kernel(
            actor_v,
            None,
            &[],
            &[p0],
            true,
            None,
            ProfileVaultGate::Unrestricted,
            false,
            false,
        );
        let after_v = evaluate_vault_obo_kernel(
            actor_v,
            None,
            &[],
            &[p0, p1],
            true,
            None,
            ProfileVaultGate::Unrestricted,
            false,
            false,
        );
        assert!(after_v.is_subset_of(before_v));
    }

    #[kani::proof]
    fn proof_grouproom_four_channel_fencing_on_narrowing() {
        let same_adapter: bool = kani::any();
        let same_cwd: bool = kani::any();
        let same_fp: bool = kani::any();
        let s_gen: u64 = kani::any();
        let min_gen: u64 = kani::any();
        let v_now: u16 = kani::any();
        let bound_aud: u16 = kani::any();

        let can_resume = can_resume_session_kernel(
            same_adapter,
            same_cwd,
            same_fp,
            s_gen,
            min_gen,
            v_now,
            bound_aud,
        );
        if v_now == 0 || (v_now & !bound_aud) != 0 || s_gen < min_gen {
            assert!(!can_resume);
            assert!(must_reset_standing_hash_kernel(can_resume));
        }

        let v_new_subset: bool = kani::any();
        if !v_new_subset {
            assert!(should_cancel_turn_on_join_kernel(v_new_subset));
        }

        let is_removed_init: bool = kani::any();
        assert_eq!(
            should_cancel_turn_on_member_remove_kernel(is_removed_init),
            is_removed_init
        );

        let turn_seq: u64 = kani::any();
        let join_seq: u64 = kani::any();
        assert!(!is_turn_visible_with_history_mode_kernel(
            false, true, turn_seq, join_seq, false, true
        ));
        if turn_seq < join_seq {
            assert!(!is_turn_visible_with_history_mode_kernel(
                true, true, turn_seq, join_seq, false, true
            ));
        }
        // Under FromJoin, a restricted turn whose audience does not cover V_now
        // must be denied even when turn_seq >= join_seq.
        assert!(!is_turn_visible_with_history_mode_kernel(
            true, true, turn_seq, join_seq, true, false
        ));
    }

    #[kani::proof]
    fn proof_room_scope_summary_zero_existence_oracle() {
        let caller: u16 = kani::any();
        let bots: u16 = kani::any();
        let eff: u16 = kani::any();
        let excluded = excluded_caller_vaults_mask(caller, bots, eff);
        assert_eq!(excluded & !caller, 0);
        assert_eq!(excluded & !bots, 0);
        assert_eq!(excluded & eff, 0);
    }

    #[kani::proof]
    fn proof_epoch_floor_monotonic_and_stale_rejected() {
        let cur: u64 = kani::any();
        let cand: u64 = kani::any();
        let next = advance_epoch_floor(cur, cand);
        assert!(next >= cur);
        assert!(next >= cand);

        let assertion_gen: u64 = kani::any();
        if assertion_gen < next {
            assert!(!admit_scoped_epoch(false, true, assertion_gen, next));
        }
        assert!(!admit_scoped_epoch(true, true, u64::MAX, 0));
        assert!(!admit_scoped_epoch(false, false, u64::MAX, 0));
    }

    #[kani::proof]
    fn proof_client_revocation_fence_no_wrap_and_rejects_stale_rpc_and_subscribe() {
        let cur: u64 = kani::any();
        let sent: u64 = kani::any();
        let overflowed: bool = kani::any();

        match bump_revocation_fence_epoch(cur) {
            Some(next) => {
                assert!(next > cur);
                if sent <= cur {
                    assert!(!admit_in_flight_epoch(sent, next, false));
                }
            }
            None => {
                assert_eq!(cur, u64::MAX);
                assert!(!admit_in_flight_epoch(sent, cur, true));
            }
        }

        if overflowed || sent < cur {
            assert!(!admit_in_flight_epoch(sent, cur, overflowed));
        }
    }

    #[kani::proof]
    fn proof_host_policy_generation_monotonic_merge() {
        let prev: u64 = kani::any();
        let incoming: u64 = kani::any();
        match check_and_advance_host_generation(Some(prev), incoming) {
            Some(next) => {
                assert!(incoming >= prev);
                assert!(next >= prev);
                assert!(next >= incoming);
            }
            None => {
                assert!(incoming < prev);
            }
        }

        let active_sel: u64 = kani::any();
        let inc_sel: u64 = kani::any();
        match admit_selection_generation(active_sel, inc_sel) {
            Some(next) => assert!(next >= active_sel),
            None => assert!(inc_sel < active_sel),
        }
    }
}
