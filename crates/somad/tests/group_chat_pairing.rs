//! Pairing Mode / Multi-Human + Agent Group Chat conformance tests (`INV-PAIR-01`..`INV-PAIR-07`).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use somad::authz::{
    AuthContext, AuthPrincipal, CompiledPolicy, canonical_viewer_id, decide_group_approval,
    evaluate_effective_vault_scope,
};
use somad::config::{BotCapTier, PrincipalKind, SomadConfig, VaultPerm};
use somad::group_room::{
    MAX_FANOUT_BOTS_PER_MESSAGE, audience_hash, group_room_sandbox_cwd, is_turn_visible_to_member,
    parse_mentions, room_scope_summary, select_target_bots,
};
use somad::harness::{HarnessKind, HarnessSessionBinding};
use somad::server::{ConnectionContext, SomadNode, somad_offered_capabilities};
use synapse::error::ErrorCode;
use synapse::ids::{
    BotId, CommandId, HostId, ItemId, RequestId, Sequence, SessionId, ThreadId, TurnId,
};
use synapse::somad::{
    ChatDeliveryMode, HistoryVisibilityMode, PrincipalRef, RoomBotMember, RoomHumanMember,
    RoomMention, RoomMentionKind, RoomPresenceActivity, RoomPrincipalKind, RoomRole,
    RoomTriggerMode, SessionKind, SessionRecord, SomadRequest, SomadResponse, TurnRecord,
};
use synapse::visibility::{ConnectionRole, Origin, Principal, PrincipalSubject, TransportTrust};
use uuid::Uuid;

fn test_policy_and_ids() -> (CompiledPolicy, Uuid, Uuid, Uuid, Uuid) {
    let host_id = Uuid::new_v4();
    let owen_id = Uuid::new_v4();
    let maya_id = Uuid::new_v4();
    let leo_id = Uuid::new_v4();
    let hearth_id = Uuid::new_v4();
    let toml_str = format!(
        r#"
schema_version = 1
mode = "standard"

[host]
id = "{host_id}"
name = "home"
key_file = "/tmp/nonexistent-host.key"
listen_unix = "/tmp/nonexistent-soma.sock"
default_device_role = "observer"

[principals.owen]
id = "{owen_id}"
kind = "human"
display_name = "Owen"

[principals.maya]
id = "{maya_id}"
kind = "human"
display_name = "Maya"

[principals.leo]
id = "{leo_id}"
kind = "human"
display_name = "Leo"

[circles.parents]
members = ["human:owen", "human:maya"]

[circles.household]
members = ["human:owen", "human:maya", "human:leo"]

[bots.hearth]
id = "{hearth_id}"
display_name = "Hearth"
contact = "public"

[bots.hearth.policy]
approvers = ["circle:parents"]

[[grants.bot]]
subjects = ["circle:parents"]
targets = ["bot:hearth"]
tier = "approve"

[[grants.bot]]
subjects = ["human:leo"]
targets = ["bot:hearth"]
tier = "chat"

[[grants.vault]]
subjects = ["circle:parents", "bot:hearth"]
vaults = ["vault:parents-finance"]
perms = ["read", "prime"]

[[grants.vault]]
subjects = ["circle:household", "bot:hearth"]
vaults = ["vault:family-calendar"]
perms = ["read", "prime", "write"]
"#
    );
    let cfg: SomadConfig = toml::from_str(&toml_str).expect("valid config");
    let policy = CompiledPolicy::compile(&cfg, None, 1).expect("compiled policy");
    (policy, owen_id, maya_id, leo_id, hearth_id)
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("soma-oos41-{label}-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn inv_pair_01_empty_viewers_fail_closed_and_cross_host_ids_never_collide() {
    let (policy, owen_id, _maya_id, leo_id, hearth_id) = test_policy_and_ids();
    let bot = AuthPrincipal::local_bot(policy.host_id, hearth_id);
    let owen = AuthPrincipal::local_human(policy.host_id, owen_id);
    let leo = AuthPrincipal::local_human(policy.host_id, leo_id);

    // Empty channel_viewers MUST return empty vault perms (fail closed).
    let empty_ctx = AuthContext {
        actor: bot,
        delegators: vec![owen],
        channel_viewers: BTreeSet::new(),
        workspace_id: None,
        profile_id: None,
        peer_ceiling: None,
        hops: 0,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: vec![hearth_id],
        policy_generation: 1,
    };
    let all_vaults = vec![
        "vault:parents-finance".to_owned(),
        "vault:family-calendar".to_owned(),
    ];
    let eff_empty = evaluate_effective_vault_scope(&policy, &empty_ctx, &all_vaults);
    assert!(eff_empty.is_empty(), "empty V(R) must fail closed");

    // Full-roster V(R) = {owen, leo} excludes parents-finance even if leo is offline.
    let room_ctx = AuthContext {
        channel_viewers: [owen, leo].into_iter().collect(),
        ..empty_ctx
    };
    let eff_room = evaluate_effective_vault_scope(&policy, &room_ctx, &all_vaults);
    assert!(!eff_room.contains_key("vault:parents-finance"));
    assert!(
        eff_room
            .get("vault:family-calendar")
            .is_some_and(|p| p.contains(&VaultPerm::Read))
    );

    // Same UUID on a remote PeerTls host MUST NOT collide with local human viewer ID.
    let remote_host = Uuid::new_v4();
    let remote_same_uuid = AuthPrincipal {
        issuer: remote_host,
        kind: PrincipalKind::Human,
        id: owen_id,
    };
    let local_vid = canonical_viewer_id(policy.host_id, &owen);
    let remote_vid = canonical_viewer_id(policy.host_id, &remote_same_uuid);
    assert_eq!(local_vid, format!("person:{owen_id}"));
    assert_eq!(remote_vid, format!("peer:{remote_host}:person:{owen_id}"));
    assert_ne!(local_vid, remote_vid);
}

#[test]
fn inv_pair_02_can_resume_inverted_and_sandbox_cwd_isolated_by_audience_hash() {
    let tid = ThreadId::new_v4();
    let bid = BotId::new_v4();
    let root = PathBuf::from("/tmp/sandboxes");
    let aud_parents: BTreeSet<String> = ["person:owen".to_owned(), "person:maya".to_owned()]
        .into_iter()
        .collect();
    let aud_family: BTreeSet<String> = [
        "person:owen".to_owned(),
        "person:maya".to_owned(),
        "person:leo".to_owned(),
    ]
    .into_iter()
    .collect();

    let h_parents = audience_hash(&aud_parents);
    let h_family = audience_hash(&aud_family);
    assert_ne!(h_parents, h_family);

    let cwd_parents = group_room_sandbox_cwd(&root, tid, bid, &h_parents);
    let cwd_family = group_room_sandbox_cwd(&root, tid, bid, &h_family);
    assert_ne!(cwd_parents, cwd_family);
    assert!(
        cwd_family
            .to_string_lossy()
            .contains(&format!("aud-{h_family}"))
    );

    let binding = HarnessSessionBinding {
        adapter_kind: HarnessKind::ClaudeCode,
        external_session_id: "sess-1".to_owned(),
        cwd: cwd_parents.clone(),
        audience_principals: aud_parents.clone(),
        policy_generation: 5,
        provider_fingerprint: "fp-1".to_owned(),
    };

    // Same audience resumes safely.
    assert!(binding.can_resume(
        HarnessKind::ClaudeCode,
        &cwd_parents,
        &aud_parents,
        5,
        "fp-1"
    ));
    // Narrowing ({owen, maya, leo} ⊄ {owen, maya}) MUST NOT resume!
    assert!(!binding.can_resume(
        HarnessKind::ClaudeCode,
        &cwd_parents,
        &aud_family,
        5,
        "fp-1"
    ));
    // Sub-audience ({owen} ⊆ {owen, maya}) is safe.
    let aud_owen: BTreeSet<String> = ["person:owen".to_owned()].into_iter().collect();
    assert!(binding.can_resume(HarnessKind::ClaudeCode, &cwd_parents, &aud_owen, 5, "fp-1"));
}

#[test]
fn inv_pair_03_from_join_and_conf_audience_filter_pre_join_turns() {
    let (policy, owen_id, _maya_id, leo_id, _hearth_id) = test_policy_and_ids();
    let host = HostId::from_uuid(policy.host_id);
    let owen_ref = PrincipalRef {
        host_id: host,
        kind: RoomPrincipalKind::Human,
        id: owen_id,
        slug: "owen".to_owned(),
    };
    let leo_ref = PrincipalRef {
        host_id: host,
        kind: RoomPrincipalKind::Human,
        id: leo_id,
        slug: "leo".to_owned(),
    };
    let session = SessionRecord {
        session_id: SessionId::new_v4(),
        thread_id: ThreadId::new_v4(),
        title: "Family".to_owned(),
        peer_tainted: false,
        latest_sequence: Sequence(10),
        kind: SessionKind::GroupRoom {
            workspace_id: None,
            project_id: None,
            host_id: host,
            created_by: owen_ref.clone(),
            roster_revision: 2,
            settings_revision: 1,
            trigger_mode: RoomTriggerMode::MentionOnly,
            lead_bot_id: None,
            history_visibility: HistoryVisibilityMode::FromJoin,
            human_members: vec![
                RoomHumanMember {
                    principal: owen_ref.clone(),
                    role: RoomRole::Owner,
                    join_sequence: 1,
                    added_by: owen_ref.clone(),
                    joined_at: synapse::ids::Timestamp::parse("2026-12-30T00:00:00Z").unwrap(),
                },
                RoomHumanMember {
                    principal: leo_ref,
                    role: RoomRole::Member,
                    join_sequence: 5,
                    added_by: owen_ref,
                    joined_at: synapse::ids::Timestamp::parse("2026-12-30T00:05:00Z").unwrap(),
                },
            ],
            bot_participants: vec![],
            archived: false,
            require_distinct_approver: false,
        },
    };
    let pre_join_turn = TurnRecord {
        turn_id: TurnId::new_v4(),
        thread_id: session.thread_id,
        item_id: ItemId::new_v4(),
        origin: Origin::new(
            "owen",
            Principal {
                subject: PrincipalSubject::Person {
                    id: synapse::ids::PersonId::from_uuid(owen_id),
                },
                display_name: None,
            },
            synapse::ids::DaemonName::parse("home").unwrap(),
            vec![],
        ),
        text: "private parents note".to_owned(),
        sequence: Sequence(2),
        created_at: synapse::ids::Timestamp::parse("2026-12-30T00:01:00Z").unwrap(),
        roster_revision: Some(1),
        conf_audience: [format!("person:{owen_id}")].into_iter().collect(),
        mentions: vec![],
        reply_to_turn_id: None,
        dispatch_override: None,
        sender_host_id: Some(host),
        sender_device_id: None,
    };
    let owen = AuthPrincipal::local_human(policy.host_id, owen_id);
    let leo = AuthPrincipal::local_human(policy.host_id, leo_id);
    let v_now: BTreeSet<String> = [format!("person:{owen_id}"), format!("person:{leo_id}")]
        .into_iter()
        .collect();
    // Leo joined at seq 5, so seq 2 MUST be filtered out.
    assert!(!is_turn_visible_to_member(
        &session,
        &pre_join_turn,
        &leo,
        &v_now
    ));
    // Owen's pre-join restricted turn is also not admissible under expanded v_now.
    assert!(!is_turn_visible_to_member(
        &session,
        &pre_join_turn,
        &owen,
        &v_now
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn inv_pair_06_six_check_group_approval_enforces_tier_roster_and_distinct_approver() {
    let (policy, owen_id, maya_id, leo_id, _hearth_id) = test_policy_and_ids();
    let owen = AuthPrincipal::local_human(policy.host_id, owen_id);
    let maya = AuthPrincipal::local_human(policy.host_id, maya_id);
    let leo = AuthPrincipal::local_human(policy.host_id, leo_id);
    let hash = "abc123";

    // Happy path: Maya approves Owen's action at matching roster_revision = 2.
    assert!(
        decide_group_approval(
            &policy,
            TransportTrust::PairedTls,
            &ConnectionRole::Operator,
            &maya,
            Some(&owen),
            true,
            "hearth",
            &[],
            hash,
            hash,
            1,
            2,
            2,
        )
        .is_ok()
    );

    // PeerTls rejected.
    assert_eq!(
        decide_group_approval(
            &policy,
            TransportTrust::PeerTls,
            &ConnectionRole::Operator,
            &maya,
            Some(&owen),
            true,
            "hearth",
            &[],
            hash,
            hash,
            1,
            2,
            2,
        ),
        Err(ErrorCode::Forbidden)
    );

    // Observer device role (default_device_role = "observer") rejected.
    assert_eq!(
        decide_group_approval(
            &policy,
            TransportTrust::PairedTls,
            &ConnectionRole::Observer,
            &maya,
            Some(&owen),
            true,
            "hearth",
            &[],
            hash,
            hash,
            1,
            2,
            2,
        ),
        Err(ErrorCode::Forbidden)
    );

    // Non-Approve human (leo has chat only) rejected.
    assert_eq!(
        decide_group_approval(
            &policy,
            TransportTrust::PairedTls,
            &ConnectionRole::Operator,
            &leo,
            Some(&owen),
            true,
            "hearth",
            &[],
            hash,
            hash,
            1,
            2,
            2,
        ),
        Err(ErrorCode::Forbidden)
    );

    // Roster drift returns ApprovalExpired.
    assert_eq!(
        decide_group_approval(
            &policy,
            TransportTrust::PairedTls,
            &ConnectionRole::Operator,
            &maya,
            Some(&owen),
            true,
            "hearth",
            &[],
            hash,
            hash,
            1,
            2,
            3,
        ),
        Err(ErrorCode::ApprovalExpired)
    );

    // Self-approval rejected when require_distinct_approver == true.
    assert_eq!(
        decide_group_approval(
            &policy,
            TransportTrust::LocalUnixOwner,
            &ConnectionRole::Operator,
            &owen,
            Some(&owen),
            true,
            "hearth",
            &[],
            hash,
            hash,
            1,
            2,
            2,
        ),
        Err(ErrorCode::Forbidden)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn inv_pair_07_oracle_free_scope_summary_and_turn_taking_mentions() {
    let (policy, owen_id, _maya_id, leo_id, hearth_id) = test_policy_and_ids();
    let host = HostId::from_uuid(policy.host_id);
    let owen_ref = PrincipalRef {
        host_id: host,
        kind: RoomPrincipalKind::Human,
        id: owen_id,
        slug: "owen".to_owned(),
    };
    let leo_ref = PrincipalRef {
        host_id: host,
        kind: RoomPrincipalKind::Human,
        id: leo_id,
        slug: "leo".to_owned(),
    };
    let bot_id = BotId::from_uuid(hearth_id);
    let bot_member = RoomBotMember {
        bot_id,
        slug: "hearth".to_owned(),
        added_by: owen_ref.clone(),
        effective_room_tier: synapse::somad::BotCapTierWire::Chat,
    };
    let session = SessionRecord {
        session_id: SessionId::new_v4(),
        thread_id: ThreadId::new_v4(),
        title: "Family".to_owned(),
        peer_tainted: false,
        latest_sequence: Sequence(1),
        kind: SessionKind::GroupRoom {
            workspace_id: None,
            project_id: None,
            host_id: host,
            created_by: owen_ref.clone(),
            roster_revision: 1,
            settings_revision: 1,
            trigger_mode: RoomTriggerMode::LeadAuto,
            lead_bot_id: Some(bot_id),
            history_visibility: HistoryVisibilityMode::FromJoin,
            human_members: vec![
                RoomHumanMember {
                    principal: owen_ref.clone(),
                    role: RoomRole::Owner,
                    join_sequence: 1,
                    added_by: owen_ref.clone(),
                    joined_at: synapse::ids::Timestamp::parse("2026-12-30T00:00:00Z").unwrap(),
                },
                RoomHumanMember {
                    principal: leo_ref.clone(),
                    role: RoomRole::Member,
                    join_sequence: 1,
                    added_by: owen_ref,
                    joined_at: synapse::ids::Timestamp::parse("2026-12-30T00:00:00Z").unwrap(),
                },
            ],
            bot_participants: vec![bot_member.clone()],
            archived: false,
            require_distinct_approver: false,
        },
    };
    let owen = AuthPrincipal::local_human(policy.host_id, owen_id);
    let leo = AuthPrincipal::local_human(policy.host_id, leo_id);

    let owen_summary = room_scope_summary(&policy, &session, &owen, &[]).unwrap();
    let leo_summary = room_scope_summary(&policy, &session, &leo, &[]).unwrap();
    assert_eq!(owen_summary.effective_vaults, leo_summary.effective_vaults);
    // Owen sees parents-finance excluded; Leo sees ZERO excluded vaults (no oracle leak!).
    assert_eq!(owen_summary.excluded_caller_vaults.len(), 1);
    assert_eq!(leo_summary.excluded_caller_vaults, []);

    // Mention parsing & lead_auto human-only suppression.
    let human_members = match &session.kind {
        SessionKind::GroupRoom { human_members, .. } => human_members.clone(),
        _ => unreachable!(),
    };
    let human_aside = parse_mentions(
        "@leo pass the salt",
        &human_members,
        std::slice::from_ref(&bot_member),
        &[],
    );
    assert_eq!(human_aside.len(), 1);
    assert_eq!(human_aside[0].kind, RoomMentionKind::Human);
    assert_eq!(
        select_target_bots(
            RoomTriggerMode::LeadAuto,
            Some(bot_id),
            std::slice::from_ref(&bot_member),
            &human_aside,
            false
        ),
        []
    );
    assert_eq!(
        select_target_bots(
            RoomTriggerMode::LeadAuto,
            Some(bot_id),
            std::slice::from_ref(&bot_member),
            &[],
            true
        ),
        []
    );
    assert_eq!(
        select_target_bots(
            RoomTriggerMode::LeadAuto,
            Some(bot_id),
            &[bot_member],
            &[],
            false
        ),
        vec![bot_id]
    );
    // Fan-out cap <= 4.
    let many_bots: Vec<RoomBotMember> = (0..6)
        .map(|i| RoomBotMember {
            bot_id: BotId::new_v4(),
            slug: format!("b{i}"),
            added_by: PrincipalRef {
                host_id: host,
                kind: RoomPrincipalKind::Human,
                id: owen_id,
                slug: "owen".to_owned(),
            },
            effective_room_tier: synapse::somad::BotCapTierWire::Chat,
        })
        .collect();
    let many_mentions: Vec<RoomMention> = many_bots
        .iter()
        .map(|b| RoomMention {
            kind: RoomMentionKind::Bot,
            principal_id: format!("bot:{}", b.slug),
        })
        .collect();
    assert_eq!(
        select_target_bots(
            RoomTriggerMode::MentionOnly,
            None,
            &many_bots,
            &many_mentions,
            false
        )
        .len(),
        MAX_FANOUT_BOTS_PER_MESSAGE
    );
    let _ = BotCapTier::Chat;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn inv_pair_05_and_07_live_rpc_presence_zero_wal_and_revision_conflict() {
    let dir = temp_dir("live-rpc");
    let sock = dir.join("soma.sock");
    let host_id = Uuid::new_v4();
    let owen_id = Uuid::new_v4();
    let hearth_id = Uuid::new_v4();
    let cfg_toml = format!(
        r#"
schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "home"
key_file = "{}"
listen_unix = "{}"
default_device_role = "operator"

[principals.owen]
id = "{owen_id}"
kind = "human"
display_name = "Owen"

[bots.hearth]
id = "{hearth_id}"
display_name = "Hearth"
contact = "public"
"#,
        dir.join("host.key").display(),
        sock.display(),
    );
    let cfg: SomadConfig = toml::from_str(&cfg_toml).expect("valid config");
    let node =
        SomadNode::open(cfg, &dir, dir.join("state"), None, Duration::ZERO).expect("open somad");
    let (_, owner_uuid) = node.owner_principal_identity().await;
    let ctx = ConnectionContext {
        trust: TransportTrust::LocalUnixOwner,
        role: ConnectionRole::Operator,
        principal_id: "human:owen".to_owned(),
        principal_uuid: owner_uuid,
        scoped_bot: None,
        delegators: Vec::new(),
        capabilities: somad_offered_capabilities(),
    };

    let (session, roster) = match node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateGroupRoom {
                command_id: CommandId::new_v4(),
                title: "Pairing Room".to_owned(),
                workspace_id: None,
                project_id: None,
                human_members: vec![],
                bot_participants: vec![BotId::from_uuid(hearth_id)],
                trigger_mode: RoomTriggerMode::MentionOnly,
                lead_bot_id: None,
                history_visibility: HistoryVisibilityMode::FromJoin,
                require_distinct_approver: false,
            },
        )
        .await
        .expect("create group room")
        .0
    {
        SomadResponse::GroupRoom { session, roster } => (session, roster),
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(roster.roster_revision, 1);
    assert_eq!(roster.settings_revision, 1);

    // Ephemeral RoomPresence MUST NOT grow WAL or advance Sequence(u64).
    let wal_path = dir.join("state").join("events.wal.jsonl");
    let wal_before = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
    let hw_before = node.store.read().await.high_water();

    let ttl = match node
        .handle_request(
            &ctx,
            RequestId(2),
            SomadRequest::SetRoomPresence {
                thread_id: session.thread_id,
                activity: RoomPresenceActivity::Typing,
            },
        )
        .await
        .expect("set presence")
        .0
    {
        SomadResponse::RoomPresenceAck { expires_in_ms, .. } => expires_in_ms,
        other => panic!("unexpected response: {other:?}"),
    };
    assert!(ttl > 0 && ttl <= 8_000);

    let wal_after = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
    let hw_after = node.store.read().await.high_water();
    assert_eq!(wal_before, wal_after, "RoomPresence must not append to WAL");
    assert_eq!(
        hw_before, hw_after,
        "RoomPresence must not advance Sequence"
    );

    // Concurrent update_group_room at base_settings_revision = 1: second fails RevisionConflict.
    let updated = match node
        .handle_request(
            &ctx,
            RequestId(3),
            SomadRequest::UpdateGroupRoom {
                command_id: CommandId::new_v4(),
                thread_id: session.thread_id,
                base_settings_revision: 1,
                title: Some("Updated Title".to_owned()),
                trigger_mode: None,
                lead_bot_id: None,
                history_visibility: None,
                approval_id: None,
                archived: None,
                require_distinct_approver: None,
            },
        )
        .await
        .expect("first update succeeds")
        .0
    {
        SomadResponse::GroupRoom { roster, .. } => roster,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(updated.settings_revision, 2);

    let conflict = node
        .handle_request(
            &ctx,
            RequestId(4),
            SomadRequest::UpdateGroupRoom {
                command_id: CommandId::new_v4(),
                thread_id: session.thread_id,
                base_settings_revision: 1,
                title: Some("Stale Title".to_owned()),
                trigger_mode: None,
                lead_bot_id: None,
                history_visibility: None,
                approval_id: None,
                archived: None,
                require_distinct_approver: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(conflict.code, ErrorCode::RevisionConflict);

    // SendChatMessage with missing or stale expected_roster_revision / expected_settings_revision
    // MUST fail with RevisionConflict.
    let missing_rev = node
        .handle_request(
            &ctx,
            RequestId(5),
            SomadRequest::SendChatMessage {
                command_id: CommandId::new_v4(),
                thread_id: session.thread_id,
                text: "missing rev".to_owned(),
                mentions: vec![],
                reply_to_turn_id: None,
                delivery_mode: ChatDeliveryMode::Queue,
                target_turn_id: None,
                human_only: false,
                expected_roster_revision: None,
                expected_settings_revision: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(missing_rev.code, ErrorCode::RevisionConflict);

    let stale_settings = node
        .handle_request(
            &ctx,
            RequestId(6),
            SomadRequest::SendChatMessage {
                command_id: CommandId::new_v4(),
                thread_id: session.thread_id,
                text: "stale settings".to_owned(),
                mentions: vec![],
                reply_to_turn_id: None,
                delivery_mode: ChatDeliveryMode::Queue,
                target_turn_id: None,
                human_only: false,
                expected_roster_revision: Some(1),
                expected_settings_revision: Some(1),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(stale_settings.code, ErrorCode::RevisionConflict);

    // Exact (roster_revision = 1, settings_revision = 2) succeeds!
    node.handle_request(
        &ctx,
        RequestId(7),
        SomadRequest::SendChatMessage {
            command_id: CommandId::new_v4(),
            thread_id: session.thread_id,
            text: "hello room".to_owned(),
            mentions: vec![],
            reply_to_turn_id: None,
            delivery_mode: ChatDeliveryMode::Queue,
            target_turn_id: None,
            human_only: true,
            expected_roster_revision: Some(1),
            expected_settings_revision: Some(2),
        },
    )
    .await
    .expect("valid send succeeds");

    // Atomic get_room_roster returns matching revisions & settings.
    let fetched = match node
        .handle_request(
            &ctx,
            RequestId(8),
            SomadRequest::GetRoomRoster {
                thread_id: session.thread_id,
            },
        )
        .await
        .expect("get_room_roster")
        .0
    {
        SomadResponse::RoomRoster { roster } => roster,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(fetched.roster_revision, 1);
    assert_eq!(fetched.settings_revision, 2);
    assert_eq!(fetched.trigger_mode, RoomTriggerMode::MentionOnly);

    let _ = Arc::strong_count(&node);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn vex_regressions_queued_cancel_lead_removal_and_durable_events() {
    let dir = temp_dir("vex-reg");
    let sock = dir.join("soma.sock");
    let host_id = Uuid::new_v4();
    let owen_id = Uuid::new_v4();
    let leo_id = Uuid::new_v4();
    let hearth_id = Uuid::new_v4();
    let cfg_toml = format!(
        r#"
schema_version = 1
mode = "standard"

[host]
id = "{host_id}"
name = "home"
key_file = "{}"
listen_unix = "{}"
default_device_role = "operator"

[principals.owen]
id = "{owen_id}"
kind = "human"
display_name = "Owen"

[principals.leo]
id = "{leo_id}"
kind = "human"
display_name = "Leo"

[bots.hearth]
id = "{hearth_id}"
display_name = "Hearth"
contact = "public"

[[grants.bot]]
subjects = ["human:owen"]
targets = ["bot:hearth"]
tier = "approve"

[[grants.bot]]
subjects = ["human:leo"]
targets = ["bot:hearth"]
tier = "chat"
"#,
        dir.join("host.key").display(),
        sock.display(),
    );
    let cfg: SomadConfig = toml::from_str(&cfg_toml).expect("valid config");
    let node =
        SomadNode::open(cfg, &dir, dir.join("state"), None, Duration::ZERO).expect("open somad");
    let ctx = ConnectionContext {
        trust: TransportTrust::LocalUnixOwner,
        role: ConnectionRole::Operator,
        principal_id: "human:owen".to_owned(),
        principal_uuid: owen_id,
        scoped_bot: None,
        delegators: Vec::new(),
        capabilities: somad_offered_capabilities(),
    };
    let bot_id = BotId::from_uuid(hearth_id);
    let (session, roster) = match node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateGroupRoom {
                command_id: CommandId::new_v4(),
                title: "Lead Room".to_owned(),
                workspace_id: None,
                project_id: None,
                human_members: vec![],
                bot_participants: vec![bot_id],
                trigger_mode: RoomTriggerMode::LeadAuto,
                lead_bot_id: Some(bot_id),
                history_visibility: HistoryVisibilityMode::FromJoin,
                require_distinct_approver: true,
            },
        )
        .await
        .expect("create group room")
        .0
    {
        SomadResponse::GroupRoom { session, roster } => (session, roster),
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(roster.trigger_mode, RoomTriggerMode::LeadAuto);
    assert_eq!(roster.settings_revision, 1);

    // Subscribe to events before adding Leo while a queued turn exists.
    let mut rx = node.events_tx.subscribe();
    let queued_tid = TurnId::new_v4();
    let queued_cancel = somad::harness::CancellationToken::new();
    {
        let mut active = node.active_room_turns.lock().await;
        active.entry(session.thread_id).or_default().insert(
            queued_tid,
            somad::group_room::ActiveRoomTurn {
                turn_id: queued_tid,
                thread_id: session.thread_id,
                bot_id,
                initiator: AuthPrincipal::local_human(host_id, owen_id),
                delegators: vec![AuthPrincipal::local_human(host_id, owen_id)],
                conf_audience: [format!("person:{owen_id}")].into_iter().collect(),
                roster_revision: 1,
                cancel_token: queued_cancel.clone(),
                peer_tainted: false,
                state: "queued".to_owned(),
                steer_guidance: Vec::new(),
                prompt_text: String::new(),
                external_session_id: None,
                session_policy_generation: None,
                session_provider_fingerprint: None,
            },
        );
    }

    // Adding Leo MUST cancel queued_tid AND emit durable RoomTurnCancelled + RoomTurnQueueUpdated
    // with strictly distinct monotonic Sequence(u64) values (#2, #5).
    let leo_ref = PrincipalRef {
        host_id: HostId::from_uuid(host_id),
        kind: RoomPrincipalKind::Human,
        id: leo_id,
        slug: "leo".to_owned(),
    };
    node.handle_request(
        &ctx,
        RequestId(2),
        SomadRequest::AddRoomMember {
            command_id: CommandId::new_v4(),
            thread_id: session.thread_id,
            base_roster_revision: 1,
            member: leo_ref,
            role: RoomRole::Member,
        },
    )
    .await
    .expect("add leo");
    assert!(
        queued_cancel.is_cancelled(),
        "queued turn must be cancelled on narrowing join"
    );

    let mut seen_seqs = BTreeSet::new();
    let mut saw_cancelled = false;
    let mut saw_queue = false;
    while let Ok(evt) = rx.try_recv() {
        assert!(
            seen_seqs.insert(evt.sequence.0),
            "duplicate sequence {}",
            evt.sequence.0
        );
        match evt.event {
            synapse::somad::SomadEvent::RoomTurnCancelled { turn_id, .. }
                if turn_id == queued_tid =>
            {
                saw_cancelled = true;
            }
            synapse::somad::SomadEvent::RoomTurnQueueUpdated { .. } => {
                saw_queue = true;
            }
            _ => {}
        }
    }
    assert!(
        saw_cancelled,
        "RoomTurnCancelled must be broadcast with distinct seq"
    );
    assert!(
        saw_queue,
        "RoomTurnQueueUpdated must be broadcast with distinct seq"
    );

    // Removing the lead bot MUST bump settings_revision and emit GroupRoomUpdated (#9).
    let removed = match node
        .handle_request(
            &ctx,
            RequestId(3),
            SomadRequest::RemoveRoomBot {
                command_id: CommandId::new_v4(),
                thread_id: session.thread_id,
                base_roster_revision: 2,
                bot_id,
            },
        )
        .await
        .expect("remove lead bot")
        .0
    {
        SomadResponse::RoomRoster { roster } => roster,
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(removed.roster_revision, 3);
    assert_eq!(removed.settings_revision, 2);
    assert_eq!(removed.trigger_mode, RoomTriggerMode::MentionOnly);
    assert_eq!(removed.lead_bot_id, None);

    let mut saw_room_updated = false;
    while let Ok(evt) = rx.try_recv() {
        if let synapse::somad::SomadEvent::GroupRoomUpdated {
            settings_revision,
            trigger_mode,
            lead_bot_id,
            ..
        } = evt.event
        {
            assert_eq!(settings_revision, 2);
            assert_eq!(trigger_mode, RoomTriggerMode::MentionOnly);
            assert_eq!(lead_bot_id, None);
            saw_room_updated = true;
        }
    }
    assert!(
        saw_room_updated,
        "RemoveRoomBot must emit durable GroupRoomUpdated"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
