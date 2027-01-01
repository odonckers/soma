use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use somad::authz::{
    AuthContext, AuthPrincipal, CompiledPolicy, PeerCeiling, evaluate_effective_scope,
    evaluate_effective_vault_scope, evaluate_gateway_vault_scope,
    normalize_vault_perms_for_subject,
};
use somad::config::{BotCapTier, VaultPerm, parse_config, validate_and_expand};
use somad::group_room::is_turn_visible_to_member;
use somad::harness::{HarnessKind, HarnessSessionBinding};
use synapse::engram::{IntegrityTier, TaintLabel};
use synapse::ids::{
    HostId, ItemId, PersonId, Sequence, SessionId, ThreadId, Timestamp, TurnId, WorkspaceId,
};
use synapse::somad::{
    HistoryVisibilityMode, PrincipalRef, RoomHumanMember, RoomPrincipalKind, RoomRole,
    RoomTriggerMode, SessionKind, SessionRecord, TurnRecord,
};
use synapse::visibility::{Origin, Principal, PrincipalSubject};
use uuid::Uuid;

fn build_policy(
    alice_tier: BotCapTier,
    bob_tier: BotCapTier,
    alice_perms: &[VaultPerm],
    bob_perms: &[VaultPerm],
    helper_perms: &[VaultPerm],
    ws_restricted: bool,
    read_only_vault: bool,
) -> (
    CompiledPolicy,
    AuthPrincipal,
    AuthPrincipal,
    AuthPrincipal,
    Uuid,
) {
    let fmt_perms = |ps: &[VaultPerm]| -> String {
        let items: Vec<&str> = ps
            .iter()
            .map(|p| match p {
                VaultPerm::Read => "\"read\"",
                VaultPerm::Prime => "\"prime\"",
                VaultPerm::Write => "\"write\"",
                VaultPerm::Admin => "\"admin\"",
            })
            .collect();
        format!("[{}]", items.join(", "))
    };
    let fmt_tier = |t: BotCapTier| match t {
        BotCapTier::None => "none",
        BotCapTier::Observe => "observe",
        BotCapTier::Chat => "chat",
        BotCapTier::Act => "act",
        BotCapTier::Approve => "approve",
    };

    let ws_id = Uuid::parse_str("019412d0-0000-7000-8000-000000000099").unwrap();
    let bot_vault_toml = if helper_perms.is_empty() {
        "{}".to_owned()
    } else {
        format!("{{ \"vault:shared\" = {} }}", fmt_perms(helper_perms))
    };

    let toml_str = format!(
        r#"
schema_version = 1
mode = "standard"

[host]
id = "019412d0-0000-7000-8000-000000000001"
name = "prop-node"
key_file = "keys/host.ed25519"
listen_unix = "run/somad.sock"
listen_tcp = []

[principals.alice]
id = "019412d0-0000-7000-8000-000000000010"
kind = "human"

[principals.bob]
id = "019412d0-0000-7000-8000-000000000011"
kind = "human"

[bots.helper]
id = "019412d0-0000-7000-8000-000000000020"
contact = "public"
tier_ceiling = "act"
vaults = {bot_vault_toml}

[[grants.bot]]
subjects = ["human:alice"]
targets = ["bot:helper"]
tier = "{}"

[[grants.bot]]
subjects = ["human:bob"]
targets = ["bot:helper"]
tier = "{}"

[[grants.vault]]
subjects = ["human:alice"]
vaults = ["vault:shared"]
perms = {}

[[grants.vault]]
subjects = ["human:bob"]
vaults = ["vault:shared"]
perms = {}
"#,
        fmt_tier(alice_tier),
        fmt_tier(bob_tier),
        fmt_perms(alice_perms),
        fmt_perms(bob_perms),
    );

    let cfg = parse_config(&toml_str).expect("valid generated config");
    validate_and_expand(&cfg, None).expect("valid expanded config");
    let mut policy = CompiledPolicy::compile(&cfg, None, 1).expect("compiled policy");
    if ws_restricted {
        policy
            .vault_workspaces
            .insert("vault:shared".to_owned(), WorkspaceId::from_uuid(ws_id));
    }
    if read_only_vault {
        policy.read_only_vaults.insert("vault:shared".to_owned());
    }
    let host_id = policy.host_id;
    let alice = AuthPrincipal {
        issuer: host_id,
        kind: somad::config::PrincipalKind::Human,
        id: Uuid::parse_str("019412d0-0000-7000-8000-000000000010").unwrap(),
    };
    let bob = AuthPrincipal {
        issuer: host_id,
        kind: somad::config::PrincipalKind::Human,
        id: Uuid::parse_str("019412d0-0000-7000-8000-000000000011").unwrap(),
    };
    let bot = AuthPrincipal::local_bot(
        host_id,
        Uuid::parse_str("019412d0-0000-7000-8000-000000000020").unwrap(),
    );
    (policy, alice, bob, bot, ws_id)
}

fn tier_strategy() -> impl Strategy<Value = BotCapTier> {
    prop_oneof![
        Just(BotCapTier::None),
        Just(BotCapTier::Observe),
        Just(BotCapTier::Chat),
        Just(BotCapTier::Act),
        Just(BotCapTier::Approve),
    ]
}

fn perms_strategy() -> impl Strategy<Value = Vec<VaultPerm>> {
    prop::collection::vec(
        prop_oneof![
            Just(VaultPerm::Read),
            Just(VaultPerm::Prime),
            Just(VaultPerm::Write),
            Just(VaultPerm::Admin),
        ],
        0..4,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn somad_obo_bounds_ws_ceiling_and_bot_admin_strip(
        alice_tier in tier_strategy(),
        bob_tier in tier_strategy(),
        alice_perms in perms_strategy(),
        bob_perms in perms_strategy(),
        helper_perms in perms_strategy(),
        ws_restricted in any::<bool>(),
        pass_correct_ws in any::<bool>(),
        read_only_vault in any::<bool>(),
        has_peer_ceiling in any::<bool>(),
    ) {
        let (policy, alice, bob, bot, ws_id) = build_policy(
            alice_tier,
            bob_tier,
            &alice_perms,
            &bob_perms,
            &helper_perms,
            ws_restricted,
            read_only_vault,
        );
        let workspace_id = if pass_correct_ws {
            Some(WorkspaceId::from_uuid(ws_id))
        } else {
            None
        };
        let peer_ceiling = has_peer_ceiling.then(|| PeerCeiling {
            enrollment_id: Uuid::now_v7(),
            grant_id: Uuid::now_v7(),
            grant_revision: 1,
            max_tier: BotCapTier::Chat,
            max_hops: 1,
            vault_ceiling: BTreeMap::from([(
                "vault:shared".to_owned(),
                BTreeSet::from([VaultPerm::Read, VaultPerm::Admin]),
            )]),
            tracker_ceiling: BTreeMap::new(),
        });

        let ctx_alice = AuthContext {
            actor: bot,
            delegators: vec![alice],
            channel_viewers: BTreeSet::from([alice]),
            workspace_id,
            profile_id: None,
            peer_ceiling: peer_ceiling.clone(),
            hops: 0,
            worker_depth: 0,
            workers_spawned: 0,
            active_handoff_ancestors: vec![bot.id],
            policy_generation: policy.policy_generation,
        };
        let ctx_both = AuthContext {
            channel_viewers: BTreeSet::from([alice, bob]),
            ..ctx_alice.clone()
        };

        let vaults = vec!["vault:shared".to_owned()];
        let scope_alice = evaluate_effective_scope(&policy, &ctx_alice, "helper", &vaults, None);
        let scope_both = evaluate_effective_scope(&policy, &ctx_both, "helper", &vaults, None);
        let vault_only_both = evaluate_effective_vault_scope(&policy, &ctx_both, &vaults);
        let gw_both = evaluate_gateway_vault_scope(&policy, &ctx_both);

        // Adding Bob as a viewer never widens tier or vaults.
        prop_assert!(scope_both.tier <= scope_alice.tier);
        prop_assert!(scope_both.tier <= BotCapTier::Act);

        let a_perms = scope_alice.vault_perms.get("vault:shared").cloned().unwrap_or_default();
        let b_perms = scope_both.vault_perms.get("vault:shared").cloned().unwrap_or_default();
        prop_assert!(b_perms.is_subset(&a_perms));

        // Workspace ceiling enforced identically across all three evaluators.
        if ws_restricted && !pass_correct_ws {
            prop_assert!(b_perms.is_empty());
            prop_assert!(vault_only_both.is_empty());
            prop_assert!(gw_both.is_empty());
        }

        // Bot actor / peer ceiling never retains VaultPerm::Admin.
        prop_assert!(!b_perms.contains(&VaultPerm::Admin));
        if let Some(vp) = vault_only_both.get("vault:shared") {
            prop_assert!(!vp.contains(&VaultPerm::Admin));
        }
        if read_only_vault {
            prop_assert!(!b_perms.contains(&VaultPerm::Write));
            prop_assert!(!b_perms.contains(&VaultPerm::Admin));
        }

        // Direct normalization of bot-only Admin yields empty set.
        let bot_admin_only = normalize_vault_perms_for_subject(
            BTreeSet::from([VaultPerm::Admin]),
            read_only_vault,
            false,
        );
        prop_assert!(bot_admin_only.is_empty());

        // Compiled bot grants with Admin-only must yield empty perms (no pre-expansion leak).
        let (admin_pol, admin_human, _b, admin_bot, _ws) = build_policy(
            BotCapTier::Act,
            BotCapTier::Act,
            &[VaultPerm::Admin],
            &[VaultPerm::Admin],
            &[VaultPerm::Admin],
            false,
            false,
        );
        prop_assert!(
            admin_pol
                .grant_vault_perms(&admin_bot, "vault:shared")
                .is_empty()
        );
        prop_assert!(
            !admin_pol
                .grant_vault_perms(&admin_human, "vault:shared")
                .is_empty()
        );
    }

    #[test]
    fn grouproom_resume_and_turn_visibility_narrowing(
        session_gen in 0u64..10u64,
        min_gen in 0u64..10u64,
        turn_seq in 0u64..10u64,
        join_seq in 0u64..10u64,
        has_extra_viewer in any::<bool>(),
    ) {
        let host = HostId::new_v4();
        let alice = PersonId::new_v4();
        let bob = PersonId::new_v4();
        let alice_str = format!("person:{alice}");
        let bob_str = format!("person:{bob}");

        let binding = HarnessSessionBinding {
            adapter_kind: HarnessKind::Codex,
            external_session_id: "sess-1".to_owned(),
            cwd: std::path::PathBuf::from("/tmp/ws"),
            audience_principals: BTreeSet::from([alice_str.clone()]),
            policy_generation: session_gen,
            provider_fingerprint: "fp-1".to_owned(),
        };
        let mut cur_aud = BTreeSet::from([alice_str.clone()]);
        if has_extra_viewer {
            cur_aud.insert(bob_str.clone());
        }
        let ok = binding.can_resume(
            HarnessKind::Codex,
            std::path::Path::new("/tmp/ws"),
            &cur_aud,
            min_gen,
            "fp-1",
        );
        if has_extra_viewer || session_gen < min_gen {
            prop_assert!(!ok);
        } else {
            prop_assert!(ok);
        }

        let alice_ref = PrincipalRef {
            host_id: host,
            kind: RoomPrincipalKind::Human,
            id: alice.as_uuid(),
            slug: "alice".to_owned(),
        };
        let session = SessionRecord {
            session_id: SessionId::new_v4(),
            thread_id: ThreadId::new_v4(),
            title: "prop-room".to_owned(),
            peer_tainted: false,
            latest_sequence: Sequence(turn_seq.max(join_seq)),
            kind: SessionKind::GroupRoom {
                workspace_id: None,
                project_id: None,
                host_id: host,
                created_by: alice_ref.clone(),
                roster_revision: 1,
                settings_revision: 1,
                trigger_mode: RoomTriggerMode::MentionOnly,
                lead_bot_id: None,
                history_visibility: HistoryVisibilityMode::FromJoin,
                human_members: vec![RoomHumanMember {
                    principal: alice_ref.clone(),
                    role: RoomRole::Member,
                    join_sequence: join_seq,
                    added_by: alice_ref,
                    joined_at: Timestamp::parse("2026-12-29T12:00:00Z").unwrap(),
                }],
                bot_participants: vec![],
                archived: false,
                require_distinct_approver: false,
            },
        };
        let turn = TurnRecord {
            turn_id: TurnId::new_v4(),
            thread_id: session.thread_id,
            item_id: ItemId::new_v4(),
            origin: Origin::new(
                &alice_str,
                Principal {
                    subject: PrincipalSubject::Person { id: alice },
                    display_name: None,
                },
                synapse::ids::DaemonName::parse("prop").unwrap(),
                vec![],
            ),
            text: "hello".to_owned(),
            sequence: Sequence(turn_seq),
            created_at: Timestamp::parse("2026-12-29T12:00:00Z").unwrap(),
            roster_revision: Some(1),
            conf_audience: BTreeSet::from([alice_str.clone()]),
            mentions: vec![],
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: Some(host),
            sender_device_id: None,
        };
        let alice_auth = AuthPrincipal {
            issuer: host.as_uuid(),
            kind: somad::config::PrincipalKind::Human,
            id: alice.as_uuid(),
        };
        let outsider_auth = AuthPrincipal {
            issuer: host.as_uuid(),
            kind: somad::config::PrincipalKind::Human,
            id: bob.as_uuid(),
        };
        prop_assert!(!is_turn_visible_to_member(&session, &turn, &outsider_auth, &cur_aud));
        if turn_seq < join_seq || has_extra_viewer {
            prop_assert!(!is_turn_visible_to_member(&session, &turn, &alice_auth, &cur_aud));
        } else {
            prop_assert!(is_turn_visible_to_member(&session, &turn, &alice_auth, &cur_aud));
        }
    }

    #[test]
    fn prime_taint_attenuation_never_resurrects_empty_audience(
        extra_ids in prop::collection::btree_set("[a-z]{1,4}", 1..4),
    ) {
        let base = TaintLabel {
            conf_audience: BTreeSet::from(["person:a".to_owned()]),
            integrity_tier: IntegrityTier::T1VerifiedHuman,
            sensitive_tags: BTreeSet::new(),
        };
        let make_term = |ids: BTreeSet<String>| synapse::engram::priming::PrimedTermItem {
            id: synapse::ids::TermId::new_v4(),
            term: "acme".to_owned(),
            vault_slug: "shared".to_owned(),
            glossary_tier: synapse::engram::GlossaryTier::Workspace,
            matched_on: synapse::engram::TermMatchKind::Term,
            definition: "def".to_owned(),
            tokens: 4,
            integrity_tier: Some(IntegrityTier::T1VerifiedHuman),
            audience: Some(synapse::engram::RecordAudience::Principals { ids }),
        };
        let ans = synapse::engram::priming::PrimeAnswer {
            standing: synapse::engram::priming::StandingLayer {
                hash: String::new(),
                unchanged: false,
                text: None,
                items: None,
            },
            cued: synapse::engram::priming::RenderedLayer {
                text: String::new(),
                items: vec![],
            },
            recent: synapse::engram::priming::RenderedLayer {
                text: String::new(),
                items: vec![],
            },
            terminology: synapse::engram::priming::RenderedTerminologyLayer {
                text: String::new(),
                items: vec![
                    make_term(BTreeSet::from(["person:b".to_owned()])),
                    make_term(extra_ids),
                ],
            },
            left_out: synapse::engram::priming::LeftOutCounts {
                standing: 0,
                cued: 0,
                recent: 0,
                terminology: 0,
            },
            token_estimate: "0".to_owned(),
            decision_id: synapse::ids::DecisionId::new_v4(),
            context_hash: String::new(),
            policy_version: "1".to_owned(),
        };
        let out = somad::engram_bridge::attenuate_taint_from_prime(base, &ans);
        prop_assert!(out.conf_audience.is_empty());
    }

    #[test]
    fn nested_circle_dag_membership_and_edge_revocation_monotonic(
        include_child in any::<bool>(),
        include_alice in any::<bool>(),
        include_bob in any::<bool>(),
        extra_hop in any::<bool>(),
    ) {
        let mut child_members = Vec::new();
        if include_alice {
            child_members.push("\"human:alice\"");
        }
        if include_bob {
            child_members.push("\"human:bob\"");
        }
        let parent_includes = if include_child {
            "includes = [\"circle:child\"]"
        } else {
            "includes = []"
        };
        let toml_str = format!(
            r#"
schema_version = 1
mode = "standard"

[host]
id = "019412d0-0000-7000-8000-000000000001"
name = "prop-node"
key_file = "keys/host.ed25519"
listen_unix = "run/somad.sock"
listen_tcp = []

[principals.alice]
id = "019412d0-0000-7000-8000-000000000010"
kind = "human"

[principals.bob]
id = "019412d0-0000-7000-8000-000000000011"
kind = "human"

[circles.child]
members = [{}]

[circles.parent]
{parent_includes}

[bots.helper]
id = "019412d0-0000-7000-8000-000000000020"
contact = "public"
tier_ceiling = "act"
vaults = {{ "vault:shared" = ["read", "write"] }}

[[grants.bot]]
subjects = ["circle:parent"]
targets = ["bot:helper"]
tier = "act"

[[grants.vault]]
subjects = ["circle:parent"]
vaults = ["vault:shared"]
perms = ["read", "prime", "write"]
"#,
            child_members.join(", ")
        );
        let cfg = parse_config(&toml_str).expect("valid circle config");
        validate_and_expand(&cfg, None).expect("valid expanded circle config");
        let policy = CompiledPolicy::compile(&cfg, None, 1).expect("compiled circle policy");
        let host_id = policy.host_id;
        let alice = AuthPrincipal {
            issuer: host_id,
            kind: somad::config::PrincipalKind::Human,
            id: Uuid::parse_str("019412d0-0000-7000-8000-000000000010").unwrap(),
        };
        let bob = AuthPrincipal {
            issuer: host_id,
            kind: somad::config::PrincipalKind::Human,
            id: Uuid::parse_str("019412d0-0000-7000-8000-000000000011").unwrap(),
        };
        let bot = AuthPrincipal::local_bot(
            host_id,
            Uuid::parse_str("019412d0-0000-7000-8000-000000000020").unwrap(),
        );

        let alice_perms = policy.grant_vault_perms(&alice, "vault:shared");
        let bob_perms = policy.grant_vault_perms(&bob, "vault:shared");
        let expected_alice = include_child && include_alice;
        let expected_bob = include_child && include_bob;
        prop_assert_eq!(!alice_perms.is_empty(), expected_alice);
        prop_assert_eq!(!bob_perms.is_empty(), expected_bob);

        let ctx_one = AuthContext {
            actor: bot,
            delegators: vec![alice],
            channel_viewers: BTreeSet::from([alice]),
            workspace_id: None,
            profile_id: None,
            peer_ceiling: None,
            hops: 0,
            worker_depth: 0,
            workers_spawned: 0,
            active_handoff_ancestors: vec![bot.id],
            policy_generation: 1,
        };
        let mut ctx_hop = ctx_one.clone();
        if extra_hop {
            ctx_hop.delegators.push(bob);
            ctx_hop.hops = 1;
        }
        let s1 = evaluate_effective_scope(&policy, &ctx_one, "helper", &["vault:shared".to_owned()], None);
        let s2 = evaluate_effective_scope(&policy, &ctx_hop, "helper", &["vault:shared".to_owned()], None);
        prop_assert!(s2.tier <= s1.tier);
        let p1 = s1.vault_perms.get("vault:shared").cloned().unwrap_or_default();
        let p2 = s2.vault_perms.get("vault:shared").cloned().unwrap_or_default();
        prop_assert!(p2.is_subset(&p1));
        if extra_hop && !expected_bob {
            prop_assert_eq!(s2.tier, BotCapTier::None);
            prop_assert!(p2.is_empty());
        }
    }

    #[test]
    fn grouproom_roster_mutation_sequence_narrows_all_channels(
        ops in prop::collection::vec(0u8..4u8, 1..12),
    ) {
        let (policy, alice, bob, bot, _ws) = build_policy(
            BotCapTier::Act,
            BotCapTier::Observe,
            &[VaultPerm::Read, VaultPerm::Prime, VaultPerm::Write],
            &[VaultPerm::Read],
            &[VaultPerm::Read, VaultPerm::Prime, VaultPerm::Write],
            false,
            false,
        );
        let host = synapse::ids::HostId::from_uuid(policy.host_id);
        let alice_ref = PrincipalRef {
            host_id: host,
            kind: RoomPrincipalKind::Human,
            id: alice.id,
            slug: "alice".to_owned(),
        };
        let bob_ref = PrincipalRef {
            host_id: host,
            kind: RoomPrincipalKind::Human,
            id: bob.id,
            slug: "bob".to_owned(),
        };
        let alice_id = format!("person:{}", alice.id);
        let bob_id = format!("person:{}", bob.id);
        let mut session = SessionRecord {
            session_id: SessionId::new_v4(),
            thread_id: ThreadId::new_v4(),
            title: "mut-room".to_owned(),
            peer_tainted: false,
            latest_sequence: Sequence(0),
            kind: SessionKind::GroupRoom {
                workspace_id: None,
                project_id: None,
                host_id: host,
                created_by: alice_ref.clone(),
                roster_revision: 1,
                settings_revision: 1,
                trigger_mode: RoomTriggerMode::MentionOnly,
                lead_bot_id: None,
                history_visibility: HistoryVisibilityMode::FromJoin,
                human_members: vec![RoomHumanMember {
                    principal: alice_ref.clone(),
                    role: RoomRole::Owner,
                    join_sequence: 0,
                    added_by: alice_ref.clone(),
                    joined_at: Timestamp::parse("2026-12-29T12:00:00Z").unwrap(),
                }],
                bot_participants: vec![synapse::somad::RoomBotMember {
                    bot_id: synapse::ids::BotId::from_uuid(bot.id),
                    slug: "helper".to_owned(),
                    added_by: alice_ref.clone(),
                    effective_room_tier: synapse::somad::BotCapTierWire::Act,
                }],
                archived: false,
                require_distinct_approver: false,
            },
        };
        let alice_turn = TurnRecord {
            turn_id: TurnId::new_v4(),
            thread_id: session.thread_id,
            item_id: ItemId::new_v4(),
            origin: Origin::new(
                &alice_id,
                Principal {
                    subject: PrincipalSubject::Person {
                        id: PersonId::from_uuid(alice.id),
                    },
                    display_name: None,
                },
                synapse::ids::DaemonName::parse("prop").unwrap(),
                vec![],
            ),
            text: "alice-only".to_owned(),
            sequence: Sequence(5),
            created_at: Timestamp::parse("2026-12-29T12:00:00Z").unwrap(),
            roster_revision: Some(1),
            conf_audience: BTreeSet::from([alice_id.clone()]),
            mentions: vec![],
            reply_to_turn_id: None,
            dispatch_override: None,
            sender_host_id: Some(host),
            sender_device_id: None,
        };
        let binding = HarnessSessionBinding {
            adapter_kind: HarnessKind::Codex,
            external_session_id: "room-sess".to_owned(),
            cwd: std::path::PathBuf::from("/tmp/ws"),
            audience_principals: BTreeSet::from([alice_id.clone()]),
            policy_generation: 1,
            provider_fingerprint: "fp-1".to_owned(),
        };

        for (seq, op) in (7u64..).zip(ops) {
            let SessionKind::GroupRoom {
                ref mut human_members,
                ref mut bot_participants,
                ref mut roster_revision,
                ..
            } = session.kind
            else {
                unreachable!();
            };
            match op {
                0 => {
                    if !human_members.iter().any(|m| m.principal.id == bob.id) {
                        human_members.push(RoomHumanMember {
                            principal: bob_ref.clone(),
                            role: RoomRole::Member,
                            join_sequence: seq,
                            added_by: alice_ref.clone(),
                            joined_at: Timestamp::parse("2026-12-29T12:00:00Z").unwrap(),
                        });
                        *roster_revision += 1;
                    }
                }
                1 => {
                    let before = human_members.len();
                    human_members.retain(|m| m.principal.id != bob.id);
                    if human_members.len() != before {
                        *roster_revision += 1;
                    }
                }
                _ => {}
            }
            somad::group_room::recompute_bot_room_tiers(
                &policy,
                None,
                human_members,
                bot_participants,
                &[],
            );
            let has_bob = human_members.iter().any(|m| m.principal.id == bob.id);
            let expected_tier = if has_bob {
                synapse::somad::BotCapTierWire::Observe
            } else {
                synapse::somad::BotCapTierWire::Act
            };
            prop_assert_eq!(bot_participants[0].effective_room_tier, expected_tier);

            let mut cur_aud = BTreeSet::from([alice_id.clone()]);
            if has_bob {
                cur_aud.insert(bob_id.clone());
            }
            // Channels A & D: resume & standing-hash reset follow live roster.
            let can_resume = binding.can_resume(
                HarnessKind::Codex,
                std::path::Path::new("/tmp/ws"),
                &cur_aud,
                1,
                "fp-1",
            );
            prop_assert_eq!(can_resume, !has_bob);
            prop_assert_eq!(
                synapse::security_kernel::must_reset_standing_hash_kernel(can_resume),
                has_bob
            );
            // Channel B: restricted Alice turn denied whenever Bob is in the room.
            prop_assert_eq!(
                is_turn_visible_to_member(&session, &alice_turn, &alice, &cur_aud),
                !has_bob
            );
            // Channel C: joining Bob cancels Alice-only in-flight turns.
            prop_assert_eq!(
                synapse::security_kernel::should_cancel_turn_on_join_kernel(
                    cur_aud.is_subset(&alice_turn.conf_audience)
                ),
                has_bob
            );
            // Oracle-free scope summary.
            let summary = somad::group_room::room_scope_summary(&policy, &session, &alice, &[]);
            if let Some(s) = summary {
                for v in &s.excluded_caller_vaults {
                    prop_assert!(!s.effective_vaults.contains(v));
                }
            }
        }
    }
}
