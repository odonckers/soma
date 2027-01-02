use proptest::prelude::*;
use synapse::engram::VaultPerm;
use synapse::engram::authz::{normalize_vault_perms, normalize_vault_perms_for_subject};
use synapse::ids::Sequence;
use synapse::replay::{
    CreditError, CreditWindow, ServerResumePlan, StreamStep, SubscriptionStreamState,
    evaluate_server_resume,
};
use synapse::security_kernel::{
    CircleDagError, MAX_CIRCLE_DAG_DEPTH, MAX_DELEGATED_TIER, ProfileVaultGate, VaultPermSet,
    admit_in_flight_epoch, admit_scoped_epoch, admit_selection_generation, advance_epoch_floor,
    bump_revocation_fence_epoch, can_resume_session_kernel, check_and_advance_host_generation,
    evaluate_tier_obo_kernel, evaluate_vault_obo_kernel, excluded_caller_vaults_mask,
    is_turn_visible_with_history_mode_kernel, must_reset_standing_hash_kernel,
    narrow_audience_mask, should_cancel_turn_on_join_kernel,
    should_cancel_turn_on_member_remove_kernel, validate_and_expand_circle_dag_u16,
};

fn perm_set_strategy() -> impl Strategy<Value = VaultPermSet> {
    (0u8..16u8).prop_map(VaultPermSet)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn vault_perm_normalize_matches_engram_and_is_idempotent(
        raw in 0u8..16u8,
        read_only in any::<bool>(),
        allow_admin in any::<bool>(),
    ) {
        let p = VaultPermSet(raw);
        let n1 = p.normalize(read_only, allow_admin);
        let n2 = n1.normalize(read_only, allow_admin);
        prop_assert_eq!(n1, n2);

        let btree = p.to_engram_set();
        prop_assert_eq!(
            VaultPermSet::from_engram_set(&normalize_vault_perms_for_subject(&btree, read_only, allow_admin)),
            n1
        );
        if allow_admin {
            prop_assert_eq!(
                VaultPermSet::from_engram_set(&normalize_vault_perms(&btree, read_only)),
                n1
            );
        }
        if n1.contains(VaultPermSet::PRIME) {
            prop_assert!(n1.contains(VaultPermSet::READ));
        }
        if read_only {
            prop_assert!(!n1.contains(VaultPermSet::WRITE));
            prop_assert!(!n1.contains(VaultPermSet::ADMIN));
        }
        if !allow_admin {
            prop_assert!(!n1.contains(VaultPermSet::ADMIN));
            if btree.len() == 1 && btree.contains(&VaultPerm::Admin) {
                prop_assert!(n1.is_empty());
            }
        }
    }

    #[test]
    fn vault_obo_lattice_laws_and_zero_annihilation(
        actor in perm_set_strategy(),
        target in perm_set_strategy(),
        delegators in prop::collection::vec(perm_set_strategy(), 0..6),
        viewers in prop::collection::vec(perm_set_strategy(), 0..6),
        peer in prop::option::of(perm_set_strategy()),
        ws_ok in any::<bool>(),
        read_only in any::<bool>(),
        allow_admin in any::<bool>(),
    ) {
        let eff = evaluate_vault_obo_kernel(
            actor,
            Some(target),
            &delegators,
            &viewers,
            ws_ok,
            peer,
            ProfileVaultGate::Unrestricted,
            read_only,
            allow_admin,
        );
        if !ws_ok || viewers.is_empty() || actor.is_empty() || target.is_empty() {
            prop_assert!(eff.is_empty());
        } else {
            prop_assert!(eff.is_subset_of(actor.normalize(read_only, allow_admin)));
            prop_assert!(eff.is_subset_of(target.normalize(read_only, false)));
            for d in &delegators {
                prop_assert!(eff.is_subset_of(d.normalize(read_only, true)));
            }
            for v in &viewers {
                prop_assert!(eff.is_subset_of(v.normalize(read_only, true)));
            }
            if let Some(p) = peer {
                prop_assert!(eff.is_subset_of(p.normalize(read_only, false)));
            }
        }

        let mut rev_d = delegators;
        rev_d.reverse();
        let mut rev_v = viewers;
        rev_v.reverse();
        let eff_rev = evaluate_vault_obo_kernel(
            actor,
            Some(target),
            &rev_d,
            &rev_v,
            ws_ok,
            peer,
            ProfileVaultGate::Unrestricted,
            read_only,
            allow_admin,
        );
        prop_assert_eq!(eff, eff_rev);
    }

    #[test]
    fn tier_obo_bounded_by_all_participants_and_act(
        target in 0u8..=4u8,
        actor in prop::option::of(0u8..=4u8),
        delegators in prop::collection::vec(0u8..=4u8, 0..6),
        viewers in prop::collection::vec(0u8..=4u8, 0..6),
        peer in prop::option::of(0u8..=4u8),
    ) {
        let eff = evaluate_tier_obo_kernel(target, actor, &delegators, &viewers, peer);
        prop_assert!(eff <= MAX_DELEGATED_TIER);
        if viewers.is_empty() {
            prop_assert_eq!(eff, 0);
        } else {
            prop_assert!(eff <= target);
            if let Some(a) = actor {
                prop_assert!(eff <= a);
            }
            for d in &delegators {
                prop_assert!(eff <= *d);
            }
            for v in &viewers {
                prop_assert!(eff <= *v);
            }
            if let Some(p) = peer {
                prop_assert!(eff <= p);
            }
        }
    }

    #[test]
    fn circle_dag_monotonic_on_edge_removal_and_rejects_deep_or_cyclic(
        direct in prop::array::uniform6(any::<u16>()),
        edges in prop::array::uniform6(0u16..64u16),
        drop_u in 0usize..6usize,
        drop_v in 0usize..6usize,
    ) {
        if let Ok(base) = validate_and_expand_circle_dag_u16(&direct, &edges) {
            let mut narrowed = edges;
            narrowed[drop_u] &= !(1u16 << drop_v);
            let after = validate_and_expand_circle_dag_u16(&direct, &narrowed).unwrap();
            for i in 0..6 {
                prop_assert_eq!(after[i] & !base[i], 0);
            }
        }

        // Depth > MAX_CIRCLE_DAG_DEPTH must fail with DepthExceeded.
        let mut chain = [0u16; MAX_CIRCLE_DAG_DEPTH + 2];
        let members = [1u16; MAX_CIRCLE_DAG_DEPTH + 2];
        for (i, slot) in chain.iter_mut().enumerate().take(MAX_CIRCLE_DAG_DEPTH + 1) {
            *slot = 1u16 << (i + 1);
        }
        prop_assert_eq!(
            validate_and_expand_circle_dag_u16(&members, &chain),
            Err(CircleDagError::DepthExceeded)
        );
        prop_assert_eq!(
            validate_and_expand_circle_dag_u16(&[0u16; 17], &[0u16; 17]),
            Err(CircleDagError::TooManyCircles)
        );
        prop_assert_eq!(
            validate_and_expand_circle_dag_u16(&[0u16; 0], &[0u16; 0]),
            Ok([0u16; 0])
        );
    }

    #[test]
    fn audience_narrowing_and_grouproom_four_channels(
        seq in prop::collection::vec(any::<u16>(), 1..16),
        same_adapter in any::<bool>(),
        same_cwd in any::<bool>(),
        same_fp in any::<bool>(),
        s_gen in any::<u64>(),
        min_gen in any::<u64>(),
        v_now in any::<u16>(),
        bound_aud in any::<u16>(),
        turn_seq in any::<u64>(),
        join_seq in any::<u64>(),
        caller_mask in any::<u16>(),
        bot_mask in any::<u16>(),
        eff_mask in any::<u16>(),
    ) {
        let mut cur = seq[0];
        for &obs in &seq[1..] {
            let next = narrow_audience_mask(cur, obs);
            prop_assert_eq!(next & !cur, 0);
            prop_assert_eq!(next & !obs, 0);
            if cur == 0 {
                prop_assert_eq!(next, 0);
            }
            cur = next;
        }

        let resume = can_resume_session_kernel(
            same_adapter,
            same_cwd,
            same_fp,
            s_gen,
            min_gen,
            v_now,
            bound_aud,
        );
        if v_now == 0 || (v_now & !bound_aud) != 0 || s_gen < min_gen {
            prop_assert!(!resume);
            prop_assert!(must_reset_standing_hash_kernel(resume));
        }
        prop_assert!(should_cancel_turn_on_join_kernel(false));
        prop_assert!(!should_cancel_turn_on_join_kernel(true));
        prop_assert!(should_cancel_turn_on_member_remove_kernel(true));
        prop_assert!(!should_cancel_turn_on_member_remove_kernel(false));
        prop_assert!(!is_turn_visible_with_history_mode_kernel(false, true, turn_seq, join_seq, false, true));
        if turn_seq < join_seq {
            prop_assert!(!is_turn_visible_with_history_mode_kernel(true, true, turn_seq, join_seq, false, true));
        }
        // Under FromJoin, a restricted turn whose audience does not cover V_now is always denied.
        prop_assert!(!is_turn_visible_with_history_mode_kernel(true, true, turn_seq, join_seq, true, false));
        prop_assert_eq!(
            is_turn_visible_with_history_mode_kernel(true, true, turn_seq, join_seq, true, true),
            turn_seq >= join_seq
        );

        let excluded = excluded_caller_vaults_mask(caller_mask, bot_mask, eff_mask);
        prop_assert_eq!(excluded & !caller_mask, 0);
        prop_assert_eq!(excluded & !bot_mask, 0);
        prop_assert_eq!(excluded & eff_mask, 0);
    }

    #[test]
    fn revocation_fence_epochs_and_replay_zero_oracle(
        cur in any::<u64>(),
        cand in any::<u64>(),
        sent in any::<u64>(),
        after in prop::option::of(any::<u64>()),
        min_retained in prop::option::of(any::<u64>()),
        high_water in prop::option::of(any::<u64>()),
    ) {
        let floor = advance_epoch_floor(cur, cand);
        prop_assert!(floor >= cur && floor >= cand);
        if sent < floor {
            prop_assert!(!admit_scoped_epoch(false, true, sent, floor));
        }
        if let Some(next) = bump_revocation_fence_epoch(cur) {
            prop_assert!(next > cur);
            if sent <= cur {
                prop_assert!(!admit_in_flight_epoch(sent, next, false));
            }
        } else {
            prop_assert_eq!(cur, u64::MAX);
            prop_assert!(!admit_in_flight_epoch(sent, cur, true));
        }
        match check_and_advance_host_generation(Some(cur), cand) {
            Some(next) => prop_assert!(next >= cur && next >= cand),
            None => prop_assert!(cand < cur),
        }
        match admit_selection_generation(cur, cand) {
            Some(next) => prop_assert!(next >= cur),
            None => prop_assert!(cand < cur),
        }

        prop_assert_eq!(
            evaluate_server_resume(
                after.map(Sequence),
                min_retained.map(Sequence),
                high_water.map(Sequence),
                false,
            ),
            ServerResumePlan::NotFound
        );
    }

    #[test]
    fn subscription_stream_and_credit_window_invariants(
        events in prop::collection::vec((prop::option::of(0u64..12u64), 0u64..12u64), 0..20),
        initial_credits in any::<u32>(),
        grant_amt in any::<u32>(),
    ) {
        let mut st = SubscriptionStreamState::new(None);
        for (prev, seq) in events {
            let step = st.on_event(prev.map(Sequence), Sequence(seq));
            if step == StreamStep::Apply {
                prop_assert_eq!(st.last_applied(), Some(Sequence(seq)));
            }
        }

        let mut cw = CreditWindow::new(initial_credits);
        match cw.grant(grant_amt) {
            Ok(next) => prop_assert_eq!(next, initial_credits + grant_amt),
            Err(CreditError::Overflow) => {
                prop_assert!(initial_credits.checked_add(grant_amt).is_none());
                prop_assert_eq!(cw.remaining(), initial_credits);
            }
        }
    }
}
