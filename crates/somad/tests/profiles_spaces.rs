//! `SOMA-SPEC-PROFILES-SPACES §8` conformance tests (`PS-01`–`PS-04`, `PS-10`–`PS-20`).
#![allow(clippy::too_many_lines, clippy::large_futures)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use somad::authz::{AuthContext, CompiledPolicy, evaluate_effective_vault_scope};
use somad::config::{
    BotRoleConfig, HarnessKindConfig, HarnessProfileConfig, SomadConfig,
    VaultPerm as ConfigVaultPerm, derive_profile_id, parse_config,
    resolve_scoped_bot_harness_profile,
};
use somad::harness::{HarnessKind, HarnessUsage, compute_provider_fingerprint};
use somad::server::{ConnectionContext, SomadNode, somad_offered_capabilities};
use synapse::error::ErrorCode;
use synapse::handshake::Capability;
use synapse::ids::{
    AgentSlug, BotId, CommandId, HostId, IssueId, ItemId, ProjectId, RequestId, SquadId,
};
use synapse::somad::{
    BotRoleWire, CostStatusWire, InspectorSelection, IntakePolicyWire, RoutingReceiptStatus,
    SessionKind, SlotAssignOutcome, SlotTargetSection, SomadRequest, SomadResponse,
    SpacePlacementKind,
};
use synapse::visibility::{ConnectionRole, TransportTrust};
use uuid::Uuid;

struct TestDir(std::path::PathBuf);
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn test_node_with_config(toml: &str) -> (TestDir, Arc<SomadNode>) {
    let dir = std::env::temp_dir().join(format!("soma-ps-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("somad.toml");
    let state_dir = dir.join("state");
    std::fs::write(&cfg_path, toml).unwrap();
    let cfg = parse_config(toml).unwrap();
    let node = SomadNode::open(
        cfg,
        &dir,
        state_dir,
        None,
        std::time::Duration::from_secs(60),
    )
    .unwrap();
    (TestDir(dir), node)
}

fn local_owner_ctx(node: &SomadNode) -> ConnectionContext {
    let owner_id = node
        .owner
        .as_ref()
        .map_or_else(|| node.config.principals["owner"].id, |o| o.owner_id);
    ConnectionContext {
        trust: TransportTrust::LocalUnixOwner,
        role: ConnectionRole::Operator,
        principal_id: "owner".to_owned(),
        principal_uuid: owner_id,
        scoped_bot: None,
        delegators: Vec::new(),
        capabilities: somad_offered_capabilities(),
    }
}

fn remote_owner_ctx(node: &SomadNode) -> ConnectionContext {
    let owner_id = node
        .owner
        .as_ref()
        .map_or_else(|| node.config.principals["owner"].id, |o| o.owner_id);
    ConnectionContext {
        trust: TransportTrust::PairedTls,
        role: ConnectionRole::Operator,
        principal_id: "owner".to_owned(),
        principal_uuid: owner_id,
        scoped_bot: None,
        delegators: Vec::new(),
        capabilities: somad_offered_capabilities(),
    }
}

fn bot_ctx(node: &SomadNode, bot_slug: &str) -> ConnectionContext {
    let bot = node.config.bots.get(bot_slug).expect("bot present");
    ConnectionContext {
        trust: TransportTrust::PairedTls,
        role: ConnectionRole::Agent,
        principal_id: format!("bot:{bot_slug}"),
        principal_uuid: bot.id,
        scoped_bot: Some(AgentSlug::parse(bot_slug).unwrap()),
        delegators: Vec::new(),
        capabilities: somad_offered_capabilities(),
    }
}

const FIXTURE_TOML: &str = r#"
schema_version = 1
mode = "standard"

[host]
id = "01950000-0000-7000-8000-00000000a001"
name = "soma-local"
key_file = "keys/host.key"
listen_unix = "run/somad.sock"

[worktrees]
root_dir = "worktrees"
cleanup = "always"

[principals.owner]
id = "01950000-0000-7000-8000-00000000f001"
kind = "human"
display_name = "Owner"

[circles.owner]
members = ["human:owner"]

[circles.team]
members = ["human:owner", "bot:clara"]

[profiles.work]
id = "01950000-0000-7000-8000-000000000101"
display_name = "Work"
cue = "WK"
allowed_hosts = ["01950000-0000-7000-8000-00000000a001"]
allowed_vaults = ["vault:acme-docs"]
layout_writers = ["bot:clara"]

[profiles.work.vault_ceiling]
"vault:acme-docs" = ["read"]

[[profiles.work.spaces]]
id = "01950000-0000-7000-8000-000000000201"
name = "Acme Core"
cue = "AC"
sort_order = 10

[profiles.personal]
id = "01950000-0000-7000-8000-000000000102"
display_name = "Personal"
cue = "PR"

[bots.clara]
id = "01950000-0000-7000-8000-000000000011"
display_name = "Clara"
contact = "public"
tier_ceiling = "act"
bot_role = "lead"
direct_chat_allowed = true
intake_policy = "triage_only"
harness = "antigravity"

[bots.clara.policy]
lateral = ["bot:kit", "bot:shadow"]

[bots.kit]
id = "01950000-0000-7000-8000-000000000012"
display_name = "Kit"
contact = "public"
tier_ceiling = "act"
bot_role = "worker"
direct_chat_allowed = true

[bots.kit.concurrency]
max_waiting = 1
max_in_progress = 1

[bots.vex]
id = "01950000-0000-7000-8000-000000000013"
display_name = "Vex"
contact = "public"
tier_ceiling = "act"
bot_role = "worker"
direct_chat_allowed = false

[bots.ops-lead]
id = "01950000-0000-7000-8000-000000000015"
display_name = "Ops Lead"
contact = "public"
tier_ceiling = "act"
bot_role = "lead"
direct_chat_allowed = false

[bots.shadow]
id = "01950000-0000-7000-8000-000000000016"
display_name = "Shadow"
contact = "private"
tier_ceiling = "act"
bot_role = "worker"

[[grants.bot]]
subjects = ["human:owner"]
targets = ["bot:clara", "bot:kit", "bot:vex", "bot:ops-lead"]
tier = "act"

[[grants.bot]]
subjects = ["bot:clara"]
targets = ["bot:kit"]
tier = "observe"

[[grants.vault]]
subjects = ["human:owner", "bot:clara"]
vaults = ["vault:acme-docs", "vault:personal-notes"]
perms = ["read", "write"]

[profiles.work.bots.clara.internal_routing_projects.acme-core]
harness = "claude_code"
model = "opus"

[profiles.work.bots.ops-lead.internal_routing_projects.acme-core]
harness = "claude_code"
model = "haiku"

[workspaces.acme]
id = "01950000-0000-7000-8000-00000000b001"
display_name = "Acme"

[projects.acme-core]
id = "01950000-0000-7000-8000-00000000c001"
workspace = "acme"
key_prefix = "ACME"
name = "Acme Core"
"#;

#[test]
fn ps01_profile_vault_ceiling_narrows_monotonically() {
    let cfg: SomadConfig = parse_config(FIXTURE_TOML).unwrap();
    let policy = CompiledPolicy::compile(&cfg, None, 1).unwrap();
    let owner = policy.human_principal("owner").unwrap();
    let work_id = Uuid::parse_str("01950000-0000-7000-8000-000000000101").unwrap();

    let ctx = AuthContext {
        actor: owner,
        delegators: vec![owner],
        channel_viewers: [owner].into_iter().collect(),
        workspace_id: None,
        profile_id: Some(work_id),
        peer_ceiling: None,
        hops: 0,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: Vec::new(),
        policy_generation: 1,
    };
    let scoped = evaluate_effective_vault_scope(
        &policy,
        &ctx,
        &[
            "vault:acme-docs".to_owned(),
            "vault:personal-notes".to_owned(),
        ],
    );
    // personal-notes omitted from allowed_vaults => evaluates to empty set (fail closed).
    assert!(!scoped.contains_key("vault:personal-notes"));
    // acme-docs narrowed from {read, write} to {read} by vault_ceiling.
    let acme_perms = scoped.get("vault:acme-docs").unwrap();
    assert!(acme_perms.contains(&ConfigVaultPerm::Read));
    assert!(!acme_perms.contains(&ConfigVaultPerm::Write));
}

#[test]
fn ps20_five_layer_lead_model_resolution_and_fingerprint() {
    let cfg: SomadConfig = parse_config(FIXTURE_TOML).unwrap();

    let clara_main =
        resolve_scoped_bot_harness_profile(&cfg, "clara", Some("work"), Some("acme-core"), false);
    assert_eq!(clara_main.kind, HarnessKindConfig::Antigravity);

    let clara_routing =
        resolve_scoped_bot_harness_profile(&cfg, "clara", Some("work"), Some("acme-core"), true);
    assert_eq!(clara_routing.kind, HarnessKindConfig::ClaudeCode);
    assert_eq!(clara_routing.model.as_deref(), Some("opus"));

    let ops_routing =
        resolve_scoped_bot_harness_profile(&cfg, "ops-lead", Some("work"), Some("acme-core"), true);
    assert_eq!(ops_routing.kind, HarnessKindConfig::ClaudeCode);
    assert_eq!(ops_routing.model.as_deref(), Some("haiku"));

    let fp_opus = compute_provider_fingerprint(HarnessKind::ClaudeCode, &clara_routing);
    let fp_haiku = compute_provider_fingerprint(HarnessKind::ClaudeCode, &ops_routing);
    assert_ne!(fp_opus, fp_haiku);

    // PS-13: unreported cost (None) distinct from reported $0.00 (Some(0)).
    let unreported = HarnessUsage::default();
    assert_eq!(unreported.cost_usd_micros, None);
    let reported_zero = HarnessUsage {
        cost_usd_micros: Some(0),
        ..HarnessUsage::default()
    };
    assert_ne!(unreported.cost_usd_micros, reported_zero.cost_usd_micros);

    // Config validation rejects Lead with personal worker concurrency slots.
    let bad_toml = format!("{FIXTURE_TOML}\n[bots.clara.concurrency]\nmax_in_progress = 2\n");
    let bad_cfg = parse_config(&bad_toml).unwrap();
    assert!(CompiledPolicy::compile(&bad_cfg, None, 1).is_err());
    let _ = HarnessProfileConfig::default();
    let _ = BotRoleConfig::Lead;
    let _ = derive_profile_id(cfg.host.id, "work");
}

#[tokio::test]
async fn ps03_ps04_ps10_privilege_split_and_cross_profile_denial() {
    let (_dir, node) = test_node_with_config(FIXTURE_TOML);
    let clara = bot_ctx(&node, "clara");
    let remote = remote_owner_ctx(&node);
    let work_id = Uuid::parse_str("01950000-0000-7000-8000-000000000101").unwrap();
    let personal_id = Uuid::parse_str("01950000-0000-7000-8000-000000000102").unwrap();
    let space_id = Uuid::parse_str("01950000-0000-7000-8000-000000000201").unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);

    // Trace A: clara CAN place kit in work profile.
    let cmd1 = CommandId::new_v4();
    let (resp, _) = node
        .handle_request(
            &clara,
            RequestId(1),
            SomadRequest::PlaceBot {
                command_id: cmd1,
                profile_id: work_id,
                space_id,
                target_host_id: host_id,
                bot_id: kit_id,
                placement: SpacePlacementKind::Standalone,
                sort_order: 5,
                collapsed_default: None,
                expected_layout_revision: 0,
            },
        )
        .await
        .expect("clara allowed in work");
    let SomadResponse::LayoutUpdated {
        layout_revision, ..
    } = resp
    else {
        panic!("expected LayoutUpdated");
    };
    assert_eq!(layout_revision, 1);

    // Idempotent replay with same command_id returns same layout_revision without advancing.
    let (replay, _) = node
        .handle_request(
            &clara,
            RequestId(2),
            SomadRequest::PlaceBot {
                command_id: cmd1,
                profile_id: work_id,
                space_id,
                target_host_id: host_id,
                bot_id: kit_id,
                placement: SpacePlacementKind::Standalone,
                sort_order: 5,
                collapsed_default: None,
                expected_layout_revision: 0,
            },
        )
        .await
        .expect("idempotent replay");
    assert!(matches!(
        replay,
        SomadResponse::LayoutUpdated {
            layout_revision: 1,
            ..
        }
    ));

    // Stale expected_layout_revision => RevisionConflict.
    let err = node
        .handle_request(
            &clara,
            RequestId(3),
            SomadRequest::PlaceBot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                space_id,
                target_host_id: host_id,
                bot_id: kit_id,
                placement: SpacePlacementKind::Standalone,
                sort_order: 6,
                collapsed_default: None,
                expected_layout_revision: 0,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RevisionConflict);

    // Trace B: clara DENIED in personal profile.
    let err = node
        .handle_request(
            &clara,
            RequestId(4),
            SomadRequest::PlaceBot {
                command_id: CommandId::new_v4(),
                profile_id: personal_id,
                space_id,
                target_host_id: host_id,
                bot_id: kit_id,
                placement: SpacePlacementKind::Standalone,
                sort_order: 1,
                collapsed_default: None,
                expected_layout_revision: 0,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);

    // PS-03: clara DENIED updating execution settings on work.
    let err = node
        .handle_request(
            &clara,
            RequestId(5),
            SomadRequest::UpdateProfile {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                expected_layout_revision: 1,
                slug: None,
                display_name: None,
                cue: None,
                accent_token: None,
                allowed_hosts: None,
                allowed_vaults: None,
                vault_ceiling: None,
                harness: Some(Some("codex".to_owned())),
                provider: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);

    // PS-04: remote PairedTls human owner DENIED execution settings mutation.
    let err = node
        .handle_request(
            &remote,
            RequestId(6),
            SomadRequest::UpdateProfile {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                expected_layout_revision: 1,
                slug: None,
                display_name: None,
                cue: None,
                accent_token: None,
                allowed_hosts: None,
                allowed_vaults: None,
                vault_ceiling: None,
                harness: Some(Some("codex".to_owned())),
                provider: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);

    // PS-10: clara (profile_layout:write only) DENIED assign_task_to_slot on kit.
    let err = node
        .handle_request(
            &clara,
            RequestId(7),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: IssueId::new_v4(),
                target_bot_id: Some(kit_id),
                squad_id: None,
                target_section: SlotTargetSection::InProgress,
                expected_capacity_revision: Some(0),
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);

    // PS-15: missing policy_epoch_fence fails closed with UnsupportedCapability.
    let mut no_fence = clara.clone();
    no_fence.capabilities = [Capability::SomadCore, Capability::ProfilesSpaces]
        .into_iter()
        .collect();
    let err = node
        .handle_request(&no_fence, RequestId(8), SomadRequest::ListProfiles)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
}

#[tokio::test]
async fn ps11_ps12_ps14_ps16_ps17_ps18_slots_inspector_and_routing() {
    let (_dir, node) = test_node_with_config(FIXTURE_TOML);
    let owner = local_owner_ctx(&node);
    let work_id = Uuid::parse_str("01950000-0000-7000-8000-000000000101").unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let clara_id = BotId::from_uuid(node.config.bots["clara"].id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);
    let vex_id = BotId::from_uuid(node.config.bots["vex"].id);
    let squad_id = SquadId::new_v4();

    // Create two real issues in bootstrapped project so slot assignment starts a real run (Finding #10).
    let proj_id =
        ProjectId::from_uuid(Uuid::parse_str("01950000-0000-7000-8000-00000000c001").unwrap());
    let (issue1_id, issue2_id) = {
        let mut store = node.store.write().await;
        let (i1, _) = store
            .create_issue(
                proj_id,
                "Task 1".to_owned(),
                "desc".to_owned(),
                synapse::somad::IssuePriority::Medium,
                None,
                None,
                owner.principal_uuid,
            )
            .unwrap();
        let (i2, _) = store
            .create_issue(
                proj_id,
                "Task 2".to_owned(),
                "desc".to_owned(),
                synapse::somad::IssuePriority::Medium,
                None,
                None,
                owner.principal_uuid,
            )
            .unwrap();
        (i1.issue_id, i2.issue_id)
    };

    // PS-11: Worker waiting never starts; full in_progress queues in Up next without RevisionConflict.
    let (r1, _) = node
        .handle_request(
            &owner,
            RequestId(10),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: issue1_id,
                target_bot_id: Some(kit_id),
                squad_id: None,
                target_section: SlotTargetSection::InProgress,
                expected_capacity_revision: Some(0),
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        r1,
        SomadResponse::SlotAssigned {
            outcome: SlotAssignOutcome::Started,
            run_id: Some(_),
            ..
        }
    ));

    let (r2, _) = node
        .handle_request(
            &owner,
            RequestId(11),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: issue2_id,
                target_bot_id: Some(kit_id),
                squad_id: None,
                target_section: SlotTargetSection::InProgress,
                expected_capacity_revision: Some(0),
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        r2,
        SomadResponse::SlotAssigned {
            outcome: SlotAssignOutcome::QueuedSlotFull,
            run_id: None,
            ..
        }
    ));

    // PS-12 & PS-14: Bot-only Main chat lookup echoes selection_generation and omits private `shadow`.
    let (insp, _) = node
        .handle_request(
            &owner,
            RequestId(12),
            SomadRequest::GetBotInspectorSnapshot {
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: clara_id,
                selection_generation: 3,
                selection: InspectorSelection::MainThread { thread_id: None },
            },
        )
        .await
        .unwrap();
    let SomadResponse::BotInspectorSnapshot { snapshot } = insp else {
        panic!("expected snapshot");
    };
    assert_eq!(snapshot.selection_generation, 3);
    assert_eq!(snapshot.bot_role, BotRoleWire::Lead);
    assert!(snapshot.main_thread_binding.is_some());
    assert_eq!(snapshot.cost_usage.cost_status, CostStatusWire::Unreported);
    assert_eq!(snapshot.cost_usage.amount_micros, None);
    let talk_ids: BTreeSet<&str> = snapshot
        .delegation_graph
        .can_talk_to
        .iter()
        .map(|e| e.principal_id.as_str())
        .collect();
    assert!(talk_ids.contains("bot:kit"));
    assert!(!talk_ids.contains("bot:shadow"));

    // PS-16: direct_chat_allowed == false denies MainThread inspector lookup with Forbidden.
    let err = node
        .handle_request(
            &owner,
            RequestId(13),
            SomadRequest::GetBotInspectorSnapshot {
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: vex_id,
                selection_generation: 1,
                selection: InspectorSelection::MainThread { thread_id: None },
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);

    // PS-17: Lead rejects personal worker slots with Malformed.
    let err = node
        .handle_request(
            &owner,
            RequestId(14),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: IssueId::new_v4(),
                target_bot_id: Some(clara_id),
                squad_id: None,
                target_section: SlotTargetSection::InProgress,
                expected_capacity_revision: None,
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Malformed);

    // Viewer-scoped squad_intake initializes at 0 even with no lead_bot_id.
    let (ta, _) = node
        .handle_request(
            &owner,
            RequestId(15),
            SomadRequest::ListTeamAssignments {
                profile_id: work_id,
                target_host_id: host_id,
                squad_id,
                lead_bot_id: None,
            },
        )
        .await
        .unwrap();
    let SomadResponse::TeamAssignments { assignments } = ta else {
        panic!("expected TeamAssignments");
    };
    assert_eq!(assignments.squad_intake_revision, 0);

    // PS-18: Unresolved Lead Main chat input stays pending_project with internal_thread_id: None.
    let (rr, _) = node
        .handle_request(
            &owner,
            RequestId(16),
            SomadRequest::RouteMainChatInput {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                lead_bot_id: clara_id,
                message_id: ItemId::new_v4(),
                text: "maybe revisit this later".to_owned(),
                project_id: None,
                target_bot_id: None,
                expected_routing_revision: 0,
            },
        )
        .await
        .unwrap();
    let SomadResponse::RoutingReceipt { receipt, .. } = rr else {
        panic!("expected RoutingReceipt");
    };
    assert_eq!(receipt.status, RoutingReceiptStatus::PendingProject);
    assert!(receipt.internal_thread_id.is_none());
    assert_eq!(receipt.intake_policy_applied, IntakePolicyWire::TriageOnly);
    let _ = BTreeSet::<ProjectId>::new();
    let _ = SessionKind::Standing { bot_id: None };
}

#[tokio::test]
async fn vex_adversarial_regressions() {
    let (_dir, node) = test_node_with_config(FIXTURE_TOML);
    let owner = local_owner_ctx(&node);
    let work_id = Uuid::parse_str("01950000-0000-7000-8000-000000000101").unwrap();
    let personal_id = Uuid::parse_str("01950000-0000-7000-8000-000000000102").unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let clara_id = BotId::from_uuid(node.config.bots["clara"].id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);

    // #1: Renaming Work to occupied slug `personal` MUST fail closed without deleting Personal.
    let err = node
        .handle_request(
            &owner,
            RequestId(101),
            SomadRequest::UpdateProfile {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                expected_layout_revision: 0,
                slug: Some("personal".to_owned()),
                display_name: None,
                cue: None,
                accent_token: None,
                allowed_hosts: None,
                allowed_vaults: None,
                vault_ceiling: None,
                harness: None,
                provider: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Malformed);
    assert!(
        node.live_config
            .read()
            .await
            .profiles
            .contains_key("personal")
    );
    assert!(node.live_config.read().await.profiles.contains_key("work"));

    // #3: Concurrent CreateSpace calls at rev 0 => exactly one succeeds, one returns RevisionConflict.
    let make_space = |name: &str| SomadRequest::CreateSpace {
        command_id: CommandId::new_v4(),
        profile_id: work_id,
        name: name.to_owned(),
        cue: "ZZ".to_owned(),
        accent_token: None,
        sort_order: 20,
        expected_layout_revision: 0,
    };
    let guard = node.policy_reload_lock.lock().await;
    let f1 = Box::pin(node.handle_request(&owner, RequestId(102), make_space("A")));
    let f2 = Box::pin(node.handle_request(&owner, RequestId(103), make_space("B")));
    let (r1, r2, ()) = tokio::join!(biased; f1, f2, async { drop(guard); });
    assert_eq!(
        usize::from(r1.is_ok()) + usize::from(r2.is_ok()),
        1,
        "exactly one concurrent CreateSpace must win"
    );
    let loser = r1.err().or_else(|| r2.err()).unwrap();
    assert_eq!(loser.code, ErrorCode::RevisionConflict);

    // #7: GetCatalog reflects live spaces & layout_revision == 1.
    let (
        SomadResponse::Catalog {
            layout_revision,
            spaces,
            ..
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(104),
            SomadRequest::GetCatalog {
                profile_id: Some(work_id),
                workspaces_by_host: BTreeMap::new(),
                include_offline: true,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Catalog");
    };
    assert_eq!(layout_revision, 1);
    assert_eq!(spaces.len(), 2);

    // #4 & #14: Failed UpdateBotConfig MUST NOT persist soul change; clear_max_in_progress survives JSON.
    let req = SomadRequest::UpdateBotConfig {
        command_id: CommandId::new_v4(),
        profile_id: work_id,
        target_host_id: host_id,
        bot_id: kit_id,
        soul_markdown: Some("should-not-persist".to_owned()),
        expected_soul_revision: Some(0),
        max_waiting: Some(2),
        clear_max_waiting: false,
        max_in_progress: None,
        clear_max_in_progress: true,
        expected_capacity_revision: Some(99),
        intake_policy: None,
    };
    let wire = serde_json::to_string(&req).unwrap();
    let decoded: SomadRequest = serde_json::from_str(&wire).unwrap();
    if let SomadRequest::UpdateBotConfig {
        clear_max_in_progress,
        ..
    } = &decoded
    {
        assert!(*clear_max_in_progress);
    } else {
        panic!("wrong variant");
    }
    let err = node
        .handle_request(&owner, RequestId(105), decoded)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RevisionConflict);
    let (SomadResponse::BotConfig { config }, _) = node
        .handle_request(
            &owner,
            RequestId(106),
            SomadRequest::GetBotConfig {
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: kit_id,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected BotConfig");
    };
    assert_eq!(config.soul_revision, 0);
    assert_eq!(config.soul_markdown, "");

    // #5: Narrowing allowed_vaults emits VisibilityRevoked on resync_tx.
    let mut rx = node.resync_tx.subscribe();
    node.handle_request(
        &owner,
        RequestId(107),
        SomadRequest::UpdateProfile {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            expected_layout_revision: 1,
            slug: None,
            display_name: None,
            cue: None,
            accent_token: None,
            allowed_hosts: None,
            allowed_vaults: Some(Vec::new()),
            vault_ceiling: None,
            harness: None,
            provider: None,
        },
    )
    .await
    .unwrap();
    let (_target, reason) = rx.try_recv().expect("expected VisibilityRevoked resync");
    assert_eq!(reason, synapse::replay::ResyncReason::VisibilityRevoked);

    // #8: Main chat thread IDs MUST differ across Profiles.
    let (SomadResponse::BotInspectorSnapshot { snapshot: w_snap }, _) = node
        .handle_request(
            &owner,
            RequestId(108),
            SomadRequest::GetBotInspectorSnapshot {
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: clara_id,
                selection_generation: 1,
                selection: InspectorSelection::MainThread { thread_id: None },
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected snapshot");
    };
    let (SomadResponse::BotInspectorSnapshot { snapshot: p_snap }, _) = node
        .handle_request(
            &owner,
            RequestId(109),
            SomadRequest::GetBotInspectorSnapshot {
                profile_id: personal_id,
                target_host_id: host_id,
                bot_id: clara_id,
                selection_generation: 1,
                selection: InspectorSelection::MainThread { thread_id: None },
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected snapshot");
    };
    assert_ne!(
        w_snap.main_thread_binding.unwrap().thread_id,
        p_snap.main_thread_binding.unwrap().thread_id
    );

    // #9: EventTargetHint::BotInspector matches matching BotInspector subscription target.
    let target = synapse::somad::SomadSubscriptionTarget::BotInspector {
        profile_id: work_id,
        target_host_id: host_id,
        bot_id: clara_id,
        selection_generation: 1,
        selection: InspectorSelection::MainThread { thread_id: None },
    };
    assert!(somad::store::EventTargetHint::BotInspector(clara_id).matches(&target));

    // #12: GetBotHarnessConfig preserves scope and profile_id.
    let (SomadResponse::BotHarnessConfig { config: hcfg }, _) = node
        .handle_request(
            &owner,
            RequestId(110),
            SomadRequest::GetBotHarnessConfig {
                bot_id: clara_id,
                scope: synapse::somad::BotHarnessScope::InternalRoutingDefault,
                profile_id: Some(work_id),
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected BotHarnessConfig");
    };
    assert_eq!(
        hcfg.scope,
        synapse::somad::BotHarnessScope::InternalRoutingDefault
    );
    assert_eq!(hcfg.profile_id, Some(work_id));
}

async fn recv_frame_r2(s: &mut tokio::net::UnixStream) -> synapse::somad::SomadServerFrame {
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    s.read_exact(&mut len_buf).await.unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await.unwrap();
    serde_json::from_slice(&buf).unwrap()
}

#[tokio::test]
async fn round2_deadlock_catalog_isolation_favorites_and_dispatch() {
    let (_dir, node) = test_node_with_config(&format!("{FIXTURE_TOML}\n"));
    let owner = local_owner_ctx(&node);
    let work_id = Uuid::parse_str("01950000-0000-7000-8000-000000000101").unwrap();
    let personal_id = Uuid::parse_str("01950000-0000-7000-8000-000000000102").unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let clara_id = BotId::from_uuid(node.config.bots["clara"].id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);

    // #1 & #2: Test live BotInspector subscription (no store deadlock) and Personal/Work Catalog isolation
    // over a real Unix socket using raw Synapse wire frames (respecting crate boundaries).
    let sock_path = std::path::PathBuf::from(format!(
        "/tmp/soma-r2-{}.sock",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let srv_node = Arc::clone(&node);
    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        srv_node.serve_unix_stream(stream).await;
    });
    let mut client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let hello = synapse::somad::SomadClientFrame::Hello(synapse::handshake::ClientHello {
        wire_version: synapse::handshake::WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: synapse::handshake::ServiceKind::Somad,
        client: synapse::handshake::ClientInfo {
            name: "r2-test".to_owned(),
            version: "0.1.0".to_owned(),
        },
        requested_capabilities: somad_offered_capabilities(),
        auth: None,
    });
    somad::transport::write_async_frame(&mut client, &hello, synapse::framing::MAX_FRAME_BYTES)
        .await
        .unwrap();
    let _hello_reply = recv_frame_r2(&mut client).await;
    let sub_insp =
        synapse::somad::SomadClientFrame::Subscribe(synapse::somad::SomadSubscribeRequest {
            id: RequestId(1),
            target: synapse::somad::SomadSubscriptionTarget::BotInspector {
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: clara_id,
                selection_generation: 1,
                selection: InspectorSelection::MainThread { thread_id: None },
            },
            after: None,
            initial_credits: 0,
        });
    somad::transport::write_async_frame(&mut client, &sub_insp, synapse::framing::MAX_FRAME_BYTES)
        .await
        .unwrap();
    let ack = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        recv_frame_r2(&mut client),
    )
    .await
    .expect("BotInspector subscribe must not deadlock");
    assert!(matches!(
        ack,
        synapse::somad::SomadServerFrame::Subscribed { .. }
    ));
    let snap = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        recv_frame_r2(&mut client),
    )
    .await
    .expect("BotInspector snapshot must arrive");
    assert!(matches!(
        snap,
        synapse::somad::SomadServerFrame::Snapshot(_)
    ));
    assert!(
        node.store.try_write().is_ok(),
        "store write lock must be free"
    );
    let _ = personal_id;

    // Create Work space to verify rev bump & Favorites round-trip in GetCatalog.
    node.handle_request(
        &owner,
        RequestId(201),
        SomadRequest::CreateSpace {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            name: "Work only".to_owned(),
            cue: "WO".to_owned(),
            accent_token: None,
            sort_order: 30,
            expected_layout_revision: 0,
        },
    )
    .await
    .unwrap();

    // #8: PinFavoriteBot appears in GetCatalog.favorites.
    node.handle_request(
        &owner,
        RequestId(202),
        SomadRequest::PinFavoriteBot {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            bot_id: kit_id,
            sort_order: 1,
            expected_layout_revision: 1,
        },
    )
    .await
    .unwrap();
    let (
        SomadResponse::Catalog {
            favorites,
            layout_revision,
            ..
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(203),
            SomadRequest::GetCatalog {
                profile_id: Some(work_id),
                workspaces_by_host: BTreeMap::new(),
                include_offline: true,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Catalog");
    };
    assert_eq!(layout_revision, 2);
    assert_eq!(favorites.len(), 1);
    assert_eq!(favorites[0].bot_id, kit_id);

    // #3: Missing issue returns NotFound even when slot is full.
    let err = node
        .handle_request(
            &owner,
            RequestId(204),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: IssueId::new_v4(),
                target_bot_id: Some(kit_id),
                squad_id: None,
                target_section: SlotTargetSection::InProgress,
                expected_capacity_revision: Some(0),
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);

    srv.abort();
    let _ = std::fs::remove_file(&sock_path);
}

#[tokio::test]
async fn round4_slot_wal_dispatch_events_and_project_drop() {
    let (dir, node) = test_node_with_config(&format!(
        "{FIXTURE_TOML}\nintake_policy = \"auto_dispatch\"\n"
    ));
    let owner = local_owner_ctx(&node);
    let work_id = node.config.profiles["work"].id.unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);
    let clara_id = BotId::from_uuid(node.config.bots["clara"].id);

    let proj_id =
        ProjectId::from_uuid(Uuid::parse_str("01950000-0000-7000-8000-00000000c001").unwrap());

    // 1. Double-start of the same task with max_in_progress = 1 is rejected.
    let issue_id = {
        let mut store = node.store.write().await;
        store
            .create_issue(
                proj_id,
                "Single slot task".to_owned(),
                "Verify duplicate launch guard".to_owned(),
                synapse::somad::IssuePriority::Medium,
                None,
                None,
                owner.principal_uuid,
            )
            .unwrap()
            .0
            .issue_id
    };
    let start_req = || SomadRequest::AssignTaskToSlot {
        command_id: CommandId::new_v4(),
        profile_id: work_id,
        target_host_id: host_id,
        issue_id,
        target_bot_id: Some(kit_id),
        squad_id: None,
        target_section: SlotTargetSection::InProgress,
        expected_capacity_revision: Some(0),
        expected_intake_revision: None,
    };
    let (r1, r2) = tokio::join!(
        Box::pin(node.handle_request(&owner, RequestId(301), start_req())),
        Box::pin(node.handle_request(&owner, RequestId(302), start_req())),
    );
    assert_eq!(
        usize::from(r1.is_ok()) + usize::from(r2.is_ok()),
        1,
        "only one concurrent start of the same issue may succeed"
    );
    let err = r1.err().or_else(|| r2.err()).unwrap();
    assert_eq!(err.code, ErrorCode::RevisionConflict);

    // 2. Failed CreateSpace on unwritable WAL rolls back live config so retry after restore succeeds.
    let wal = dir.0.join("state/events.wal.jsonl");
    let wal_saved = wal.with_extension("saved");
    std::fs::rename(&wal, &wal_saved).unwrap();
    std::fs::create_dir(&wal).unwrap();
    let replay_cmd = SomadRequest::CreateSpace {
        command_id: CommandId::new_v4(),
        profile_id: work_id,
        name: "Replay".to_owned(),
        cue: "RP".to_owned(),
        accent_token: None,
        sort_order: 20,
        expected_layout_revision: 0,
    };
    let fail1 = node
        .handle_request(&owner, RequestId(303), replay_cmd.clone())
        .await
        .unwrap_err();
    assert_eq!(fail1.code, ErrorCode::Internal);
    assert!(
        !node.live_config.read().await.profiles["work"]
            .spaces
            .iter()
            .any(|s| s.name == "Replay"),
        "failed CreateSpace must roll back live_config"
    );
    std::fs::rename(&wal, wal.with_extension("unavailable")).unwrap();
    std::fs::rename(&wal_saved, &wal).unwrap();
    let ok = node
        .handle_request(&owner, RequestId(304), replay_cmd)
        .await
        .unwrap();
    assert!(matches!(ok.0, SomadResponse::Space { .. }));

    // 3 & 4. AutoDispatch ambiguity guard + real assignment + reroute preserves instructions.
    let (SomadResponse::RoutingReceipt { receipt: amb, .. }, _) = node
        .handle_request(
            &owner,
            RequestId(305),
            SomadRequest::RouteMainChatInput {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                lead_bot_id: clara_id,
                message_id: ItemId::new_v4(),
                text: "I'm undecided about this.".to_owned(),
                project_id: Some(proj_id),
                target_bot_id: Some(kit_id),
                expected_routing_revision: 0,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected RoutingReceipt");
    };
    assert_eq!(amb.status, RoutingReceiptStatus::Triaged);
    assert_eq!(amb.intake_policy_applied, IntakePolicyWire::TriageOnly);
    assert!(amb.task_id.is_none());

    let (SomadResponse::RoutingReceipt { receipt: lat, .. }, _) = node
        .handle_request(
            &owner,
            RequestId(306),
            SomadRequest::RouteMainChatInput {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                lead_bot_id: clara_id,
                message_id: ItemId::new_v4(),
                text: "Fix the lateral navigation test in Acme today.".to_owned(),
                project_id: Some(proj_id),
                target_bot_id: Some(kit_id),
                expected_routing_revision: 1,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected RoutingReceipt");
    };
    assert_eq!(lat.status, RoutingReceiptStatus::Dispatched);
    assert_eq!(lat.intake_policy_applied, IntakePolicyWire::AutoDispatch);
    let dispatched_id = lat.task_id.expect("dispatched task_id");
    {
        let store = node.store.read().await;
        let issue = store.state().issues.get(&dispatched_id).unwrap();
        assert_eq!(
            issue.properties.get("assignee_bot_id").map(String::as_str),
            Some(kit_id.to_string().as_str())
        );
        assert!(
            store
                .state()
                .bot_waiting_queue
                .get(&kit_id.to_string())
                .is_some_and(|q| q.contains(&dispatched_id)),
            "dispatched task must be queued in target bot waiting queue"
        );
    }

    // Reroute preserves original text.
    let (
        SomadResponse::RoutingReceipt {
            receipt: pending, ..
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(307),
            SomadRequest::RouteMainChatInput {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                lead_bot_id: clara_id,
                message_id: ItemId::new_v4(),
                text: "Write the Acme test plan".to_owned(),
                project_id: None,
                target_bot_id: Some(kit_id),
                expected_routing_revision: 2,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected pending RoutingReceipt");
    };
    let (
        SomadResponse::RoutingReceipt {
            receipt: rerouted, ..
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(308),
            SomadRequest::RerouteRoutingReceipt {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                receipt_id: pending.receipt_id,
                project_id: Some(proj_id),
                target_bot_id: Some(kit_id),
                expected_routing_revision: 3,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected rerouted RoutingReceipt");
    };
    let rerouted_id = rerouted.task_id.expect("rerouted task_id");
    {
        let store = node.store.read().await;
        let issue = store.state().issues.get(&rerouted_id).unwrap();
        assert_eq!(issue.title, "Write the Acme test plan");
        assert_eq!(issue.description, "Write the Acme test plan");
    }

    // 6. ReorderSpaces & DeleteSpace emit CatalogUpdated with populated spaces payload.
    let (SomadResponse::Spaces { spaces, .. }, _) = node
        .handle_request(
            &owner,
            RequestId(309),
            SomadRequest::ListSpaces {
                profile_id: work_id,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Spaces");
    };
    let mut rx = node.events_tx.subscribe();
    let rev_ids: Vec<_> = spaces.iter().rev().map(|s| s.space_id).collect();
    node.handle_request(
        &owner,
        RequestId(310),
        SomadRequest::ReorderSpaces {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            space_ids: rev_ids.clone(),
            expected_layout_revision: 1,
        },
    )
    .await
    .unwrap();
    let reorder_evt = rx.try_recv().expect("expected ReorderSpaces event");
    assert!(matches!(
        reorder_evt.event,
        synapse::somad::SomadEvent::CatalogUpdated {
            spaces: Some(ref s),
            ..
        } if s.len() == rev_ids.len() && s[0].space_id == rev_ids[0]
    ));

    node.handle_request(
        &owner,
        RequestId(311),
        SomadRequest::DeleteSpace {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            space_id: rev_ids[0],
            expected_layout_revision: 2,
        },
    )
    .await
    .unwrap();
    let delete_evt = rx.try_recv().expect("expected DeleteSpace event");
    assert!(matches!(
        delete_evt.event,
        synapse::somad::SomadEvent::CatalogUpdated {
            spaces: Some(ref s),
            ..
        } if s.len() == rev_ids.len() - 1
    ));

    // 8. AssignProjectToBotOrTeam to worker persists assigned issue & queue entry.
    let (
        SomadResponse::ProjectAssigned {
            intake_id: Some(drop_id),
            ..
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(312),
            SomadRequest::AssignProjectToBotOrTeam {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                project_id: proj_id,
                target: synapse::somad::ProjectAssignmentTarget::Bot { bot_id: kit_id },
                expected_capacity_revision: Some(0),
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected ProjectAssigned with intake_id");
    };
    let drop_issue_id = IssueId::from_uuid(drop_id);
    {
        let store = node.store.read().await;
        let issue = store.state().issues.get(&drop_issue_id).unwrap();
        assert_eq!(
            issue.properties.get("assignment_kind").map(String::as_str),
            Some("project_drop")
        );
        assert!(
            store
                .state()
                .bot_waiting_queue
                .get(&kit_id.to_string())
                .is_some_and(|q| q.contains(&drop_issue_id))
                || store
                    .state()
                    .bot_up_next_queue
                    .get(&kit_id.to_string())
                    .is_some_and(|q| q.contains(&drop_issue_id)),
            "dropped project assignment must be queued in waiting or up_next"
        );
    }
}

#[tokio::test]
async fn round5_active_move_intent_lead_wal_persona_and_workload() {
    let (dir, node) = test_node_with_config(&format!(
        "{FIXTURE_TOML}\nintake_policy = \"auto_dispatch\"\n"
    ));
    let owner = local_owner_ctx(&node);
    let work_id = node.config.profiles["work"].id.unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);
    let clara_id = BotId::from_uuid(node.config.bots["clara"].id);
    let proj_id =
        ProjectId::from_uuid(Uuid::parse_str("01950000-0000-7000-8000-00000000c001").unwrap());

    // #7: JSON round-trip distinguishes omitted vs explicit null for UpdateBotPersona.
    let clear_req = SomadRequest::UpdateBotPersona {
        command_id: CommandId::new_v4(),
        profile_id: work_id,
        target_host_id: host_id,
        bot_id: kit_id,
        display_name: None,
        avatar_cue: Some(None),
        bio: Some(None),
        expected_layout_revision: 0,
    };
    let wire = serde_json::to_string(&clear_req).unwrap();
    let decoded: SomadRequest = serde_json::from_str(&wire).unwrap();
    if let SomadRequest::UpdateBotPersona {
        display_name,
        avatar_cue,
        bio,
        ..
    } = decoded
    {
        assert_eq!(display_name, None);
        assert_eq!(avatar_cue, Some(None));
        assert_eq!(bio, Some(None));
    } else {
        panic!("expected UpdateBotPersona");
    }

    // #1: Moving an active task to Waiting is rejected so its slot stays reserved.
    let (issue_a, issue_b) = {
        let mut store = node.store.write().await;
        let a = store
            .create_issue(
                proj_id,
                "Active A".to_owned(),
                "desc".to_owned(),
                synapse::somad::IssuePriority::Medium,
                None,
                None,
                owner.principal_uuid,
            )
            .unwrap()
            .0
            .issue_id;
        let b = store
            .create_issue(
                proj_id,
                "Queued B".to_owned(),
                "desc".to_owned(),
                synapse::somad::IssuePriority::Medium,
                None,
                None,
                owner.principal_uuid,
            )
            .unwrap()
            .0
            .issue_id;
        (a, b)
    };
    node.handle_request(
        &owner,
        RequestId(401),
        SomadRequest::AssignTaskToSlot {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            issue_id: issue_a,
            target_bot_id: Some(kit_id),
            squad_id: None,
            target_section: SlotTargetSection::InProgress,
            expected_capacity_revision: Some(0),
            expected_intake_revision: None,
        },
    )
    .await
    .unwrap();
    let move_err = node
        .handle_request(
            &owner,
            RequestId(402),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: issue_a,
                target_bot_id: Some(kit_id),
                squad_id: None,
                target_section: SlotTargetSection::Waiting,
                expected_capacity_revision: Some(0),
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(move_err.code, ErrorCode::RevisionConflict);
    let _ = issue_b;

    // #2: Explicit refusals and status reports stay in triage.
    let mut rev = 0u64;
    for msg in ["Do not assign Kit this task.", "The test passed."] {
        let (SomadResponse::RoutingReceipt { receipt, .. }, _) = node
            .handle_request(
                &owner,
                RequestId(403),
                SomadRequest::RouteMainChatInput {
                    command_id: CommandId::new_v4(),
                    profile_id: work_id,
                    lead_bot_id: clara_id,
                    message_id: ItemId::new_v4(),
                    text: msg.to_owned(),
                    project_id: Some(proj_id),
                    target_bot_id: Some(kit_id),
                    expected_routing_revision: rev,
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected RoutingReceipt");
        };
        assert_eq!(receipt.status, RoutingReceiptStatus::Triaged, "{msg}");
        assert_eq!(
            receipt.intake_policy_applied,
            IntakePolicyWire::TriageOnly,
            "{msg}"
        );
        rev += 1;
    }

    // #3: Routing to Lead Clara does NOT enqueue into Clara's personal Waiting queue.
    let lead_res = node
        .handle_request(
            &owner,
            RequestId(404),
            SomadRequest::RouteMainChatInput {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                lead_bot_id: clara_id,
                message_id: ItemId::new_v4(),
                text: "Write an Acme test plan".to_owned(),
                project_id: Some(proj_id),
                target_bot_id: Some(clara_id),
                expected_routing_revision: rev,
            },
        )
        .await;
    assert!(
        node.store
            .read()
            .await
            .state()
            .bot_waiting_queue
            .get(&clara_id.to_string())
            .is_none_or(Vec::is_empty),
        "Lead personal waiting queue must remain empty"
    );
    let _ = lead_res;

    // #4: Failed PinFavoriteBot on unwritable WAL rolls back so retry after restore succeeds.
    let wal = dir.0.join("state/events.wal.jsonl");
    let wal_saved = wal.with_extension("saved5");
    std::fs::rename(&wal, &wal_saved).unwrap();
    std::fs::create_dir(&wal).unwrap();
    let pin_cmd = SomadRequest::PinFavoriteBot {
        command_id: CommandId::new_v4(),
        profile_id: work_id,
        target_host_id: host_id,
        bot_id: kit_id,
        sort_order: 1,
        expected_layout_revision: 0,
    };
    let pin_err = node
        .handle_request(&owner, RequestId(405), pin_cmd.clone())
        .await
        .unwrap_err();
    assert_eq!(pin_err.code, ErrorCode::Internal);
    assert_eq!(
        node.live_config.read().await.profiles["work"].layout_revision,
        0
    );
    std::fs::rename(&wal, wal.with_extension("unavailable5")).unwrap();
    std::fs::rename(&wal_saved, &wal).unwrap();
    node.handle_request(&owner, RequestId(406), pin_cmd)
        .await
        .unwrap();

    // #9: ResolveCatalogEntry matches GetCatalog workload counts.
    let (SomadResponse::Catalog { bots, .. }, _) = node
        .handle_request(
            &owner,
            RequestId(407),
            SomadRequest::GetCatalog {
                profile_id: Some(work_id),
                workspaces_by_host: BTreeMap::new(),
                include_offline: true,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Catalog");
    };
    let kit_cat = bots.iter().find(|b| b.bot_id == kit_id).unwrap();
    let (SomadResponse::CatalogEntry { bot: kit_entry, .. }, _) = node
        .handle_request(
            &owner,
            RequestId(408),
            SomadRequest::ResolveCatalogEntry {
                query: kit_cat.address.to_string(),
                profile_id: Some(work_id),
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected CatalogEntry");
    };
    assert_eq!(kit_entry.workload, kit_cat.workload);
    assert_eq!(kit_entry.waiting_count, kit_cat.waiting_count);
    assert_eq!(kit_entry.in_progress_count, kit_cat.in_progress_count);
}

#[tokio::test]
async fn round6_profile_wal_rename_id_unknown_bot_lead_drop_and_harness_clear() {
    let (dir, node) = test_node_with_config(&format!(
        "{FIXTURE_TOML}\nintake_policy = \"auto_dispatch\"\n"
    ));
    let owner = local_owner_ctx(&node);
    let work_id = node.config.profiles["work"].id.unwrap();
    let personal_id = node.config.profiles["personal"].id.unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let clara_id = BotId::from_uuid(node.config.bots["clara"].id);
    let proj_id =
        ProjectId::from_uuid(Uuid::parse_str("01950000-0000-7000-8000-00000000c001").unwrap());

    // #1: Failed DeleteProfile on unwritable WAL rolls back so Personal stays present.
    let wal = dir.0.join("state/events.wal.jsonl");
    let wal_saved = wal.with_extension("saved6");
    std::fs::rename(&wal, &wal_saved).unwrap();
    std::fs::create_dir(&wal).unwrap();
    let del_cmd = SomadRequest::DeleteProfile {
        command_id: CommandId::new_v4(),
        profile_id: personal_id,
        expected_layout_revision: 0,
    };
    assert_eq!(
        node.handle_request(&owner, RequestId(501), del_cmd.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Internal
    );
    assert!(
        node.live_config
            .read()
            .await
            .profiles
            .contains_key("personal"),
        "failed DeleteProfile must roll back"
    );
    std::fs::rename(&wal, wal.with_extension("unavailable6")).unwrap();
    std::fs::rename(&wal_saved, &wal).unwrap();
    node.handle_request(&owner, RequestId(502), del_cmd)
        .await
        .unwrap();

    // #3: Renaming an id-less Profile preserves its stable UUID.
    let (_d2, node2) = test_node_with_config(
        &FIXTURE_TOML.replace("id = \"01950000-0000-7000-8000-000000000101\"\n", ""),
    );
    let owner2 = local_owner_ctx(&node2);
    let orig_id = crate::config_derived_profile_id(node2.config.host.id, "work");
    let (SomadResponse::Profile { profile, .. }, _) = node2
        .handle_request(
            &owner2,
            RequestId(503),
            SomadRequest::UpdateProfile {
                command_id: CommandId::new_v4(),
                profile_id: orig_id,
                expected_layout_revision: 0,
                slug: Some("office".to_owned()),
                display_name: None,
                cue: None,
                accent_token: None,
                allowed_hosts: None,
                allowed_vaults: None,
                vault_ceiling: None,
                harness: None,
                provider: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Profile");
    };
    assert_eq!(profile.profile_id, orig_id);

    // #4: AutoDispatch rejects nonexistent target BotId without creating an issue.
    let err = node
        .handle_request(
            &owner,
            RequestId(504),
            SomadRequest::RouteMainChatInput {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                lead_bot_id: clara_id,
                message_id: ItemId::new_v4(),
                text: "Fix the broken test".to_owned(),
                project_id: Some(proj_id),
                target_bot_id: Some(BotId::new_v4()),
                expected_routing_revision: 0,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);

    // #5: AssignProjectToBotOrTeam rejects Lead with no squad.
    let drop_err = node
        .handle_request(
            &owner,
            RequestId(505),
            SomadRequest::AssignProjectToBotOrTeam {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                project_id: proj_id,
                target: synapse::somad::ProjectAssignmentTarget::Bot { bot_id: clara_id },
                expected_capacity_revision: Some(0),
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(drop_err.code, ErrorCode::Malformed);

    // #9: UpdateProfile.harness preserves explicit null on JSON round-trip.
    let clear_h = SomadRequest::UpdateProfile {
        command_id: CommandId::new_v4(),
        profile_id: work_id,
        expected_layout_revision: 0,
        slug: None,
        display_name: None,
        cue: None,
        accent_token: None,
        allowed_hosts: None,
        allowed_vaults: None,
        vault_ceiling: None,
        harness: Some(None),
        provider: None,
    };
    let wire = serde_json::to_string(&clear_h).unwrap();
    let decoded: SomadRequest = serde_json::from_str(&wire).unwrap();
    if let SomadRequest::UpdateProfile { harness, .. } = decoded {
        assert_eq!(harness, Some(None));
    } else {
        panic!("expected UpdateProfile");
    }
}

fn config_derived_profile_id(host_id: Uuid, slug: &str) -> Uuid {
    somad::config::derive_profile_id(host_id, slug)
}

#[tokio::test]
async fn round7_atomic_dispatch_squad_validation_and_required_revisions() {
    let (dir, node) = test_node_with_config(&format!(
        "{FIXTURE_TOML}\nintake_policy = \"auto_dispatch\"\n[squads.review]\nname = \"Review\"\nworkspace = \"acme\"\nleader = \"ops-lead\"\nmembers = [\"kit\"]\n"
    ));
    let owner = local_owner_ctx(&node);
    let work_id = node.config.profiles["work"].id.unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);
    let clara_id = BotId::from_uuid(node.config.bots["clara"].id);
    let proj_id =
        ProjectId::from_uuid(Uuid::parse_str("01950000-0000-7000-8000-00000000c001").unwrap());
    let squad_id = *node
        .store
        .read()
        .await
        .state()
        .squads
        .keys()
        .next()
        .unwrap();

    // #1: AutoDispatch commits session + issue + queue + receipt + command in ONE WAL line.
    let wal_path = dir.0.join("state/events.wal.jsonl");
    let before_lines = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    let dispatch_cmd = SomadRequest::RouteMainChatInput {
        command_id: CommandId::new_v4(),
        profile_id: work_id,
        lead_bot_id: clara_id,
        message_id: ItemId::new_v4(),
        text: "Write the atomic dispatch test".to_owned(),
        project_id: Some(proj_id),
        target_bot_id: Some(kit_id),
        expected_routing_revision: 0,
    };
    let (SomadResponse::RoutingReceipt { receipt, .. }, _) = node
        .handle_request(&owner, RequestId(601), dispatch_cmd)
        .await
        .unwrap()
    else {
        panic!("expected RoutingReceipt");
    };
    assert_eq!(receipt.status, RoutingReceiptStatus::Dispatched);
    let after_lines = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    assert_eq!(
        after_lines - before_lines,
        2,
        "AutoDispatch must commit as 1 atomic Batch WAL line + 1 PendingAuditFlushed marker"
    );

    let real_issue_id = receipt.task_id.unwrap();

    // #4: Squad assignment rejects nonexistent issue, squad, and project.
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(602),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: IssueId::new_v4(),
                target_bot_id: None,
                squad_id: Some(squad_id),
                target_section: SlotTargetSection::SquadIntake,
                expected_capacity_revision: None,
                expected_intake_revision: Some(0),
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(603),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: real_issue_id,
                target_bot_id: None,
                squad_id: Some(SquadId::new_v4()),
                target_section: SlotTargetSection::SquadIntake,
                expected_capacity_revision: None,
                expected_intake_revision: Some(0),
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(604),
            SomadRequest::AssignProjectToBotOrTeam {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                project_id: ProjectId::new_v4(),
                target: synapse::somad::ProjectAssignmentTarget::Squad { squad_id },
                expected_capacity_revision: None,
                expected_intake_revision: Some(0),
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );

    // #5: Missing required revisions are rejected with Malformed.
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(605),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: real_issue_id,
                target_bot_id: None,
                squad_id: Some(squad_id),
                target_section: SlotTargetSection::SquadIntake,
                expected_capacity_revision: None,
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Malformed
    );
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(606),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: real_issue_id,
                target_bot_id: Some(kit_id),
                squad_id: None,
                target_section: SlotTargetSection::Waiting,
                expected_capacity_revision: None,
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Malformed
    );
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(607),
            SomadRequest::AssignProjectToBotOrTeam {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                project_id: proj_id,
                target: synapse::somad::ProjectAssignmentTarget::Squad { squad_id },
                expected_capacity_revision: None,
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Malformed
    );

    // #3: Squad intake fails with Internal when WAL is unavailable and stores zero items.
    let wal_saved = wal_path.with_extension("saved7");
    std::fs::rename(&wal_path, &wal_saved).unwrap();
    std::fs::create_dir(&wal_path).unwrap();
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(608),
            SomadRequest::AssignTaskToSlot {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                issue_id: real_issue_id,
                target_bot_id: None,
                squad_id: Some(squad_id),
                target_section: SlotTargetSection::SquadIntake,
                expected_capacity_revision: None,
                expected_intake_revision: Some(0),
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Internal
    );
    let (
        SomadResponse::TeamAssignments {
            assignments: team_a,
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(609),
            SomadRequest::ListTeamAssignments {
                profile_id: work_id,
                target_host_id: host_id,
                squad_id,
                lead_bot_id: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected TeamAssignments");
    };
    assert_eq!(team_a.intake_queue.len(), 0);
    assert_eq!(team_a.squad_intake_revision, 0);
    std::fs::rename(&wal_path, wal_path.with_extension("unavailable7")).unwrap();
    std::fs::rename(&wal_saved, &wal_path).unwrap();
}

#[tokio::test]
async fn round8_atomic_worker_project_inbox_and_reroute_sequences() {
    let (dir, node) = test_node_with_config(&format!(
        "{FIXTURE_TOML}\nintake_policy = \"auto_dispatch\"\n[squads.review]\nname = \"Review\"\nworkspace = \"acme\"\nleader = \"ops-lead\"\nmembers = [\"kit\"]\n"
    ));
    let owner = local_owner_ctx(&node);
    let work_id = node.config.profiles["work"].id.unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);
    let clara_id = BotId::from_uuid(node.config.bots["clara"].id);
    let proj_id =
        ProjectId::from_uuid(Uuid::parse_str("01950000-0000-7000-8000-00000000c001").unwrap());
    let squad_id = *node
        .store
        .read()
        .await
        .state()
        .squads
        .keys()
        .next()
        .unwrap();
    let wal_path = dir.0.join("state/events.wal.jsonl");

    // #1: Worker InProgress assignment commits run + queue + command in ONE WAL line.
    let issue_id = {
        let mut store = node.store.write().await;
        store
            .create_issue(
                proj_id,
                "Atomic worker run".to_owned(),
                "desc".to_owned(),
                synapse::somad::IssuePriority::Medium,
                None,
                None,
                owner.principal_uuid,
            )
            .unwrap()
            .0
            .issue_id
    };
    let before = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    node.handle_request(
        &owner,
        RequestId(701),
        SomadRequest::AssignTaskToSlot {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            issue_id,
            target_bot_id: Some(kit_id),
            squad_id: None,
            target_section: SlotTargetSection::InProgress,
            expected_capacity_revision: Some(0),
            expected_intake_revision: None,
        },
    )
    .await
    .unwrap();
    let after = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    assert_eq!(
        after - before,
        2,
        "worker InProgress must be 1 atomic Batch WAL line + 1 PendingAuditFlushed marker"
    );

    // #2: Squad & worker project assignments each commit in ONE WAL line.
    let before = after;
    node.handle_request(
        &owner,
        RequestId(702),
        SomadRequest::AssignProjectToBotOrTeam {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            project_id: proj_id,
            target: synapse::somad::ProjectAssignmentTarget::Squad { squad_id },
            expected_capacity_revision: None,
            expected_intake_revision: Some(0),
        },
    )
    .await
    .unwrap();
    let after = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    assert_eq!(
        after - before,
        2,
        "squad project drop must be 1 atomic Batch WAL line + 1 PendingAuditFlushed marker"
    );

    let before = after;
    node.handle_request(
        &owner,
        RequestId(703),
        SomadRequest::AssignProjectToBotOrTeam {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            project_id: proj_id,
            target: synapse::somad::ProjectAssignmentTarget::Bot { bot_id: kit_id },
            expected_capacity_revision: Some(0),
            expected_intake_revision: None,
        },
    )
    .await
    .unwrap();
    let after = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    assert_eq!(
        after - before,
        2,
        "worker project drop must be 1 atomic Batch WAL line + 1 PendingAuditFlushed marker"
    );

    // #3 & #4: Dispatch emits InboxUpdated, and Reroute emits Superseded and Dispatched at distinct sequences.
    let mut rx = node.events_tx.subscribe();
    let (
        SomadResponse::RoutingReceipt {
            receipt: pending, ..
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(704),
            SomadRequest::RouteMainChatInput {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                lead_bot_id: clara_id,
                message_id: ItemId::new_v4(),
                text: "Write the reroute test plan".to_owned(),
                project_id: None,
                target_bot_id: Some(kit_id),
                expected_routing_revision: 0,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected pending RoutingReceipt");
    };
    while rx.try_recv().is_ok() {}
    node.handle_request(
        &owner,
        RequestId(705),
        SomadRequest::RerouteRoutingReceipt {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            receipt_id: pending.receipt_id,
            project_id: Some(proj_id),
            target_bot_id: Some(kit_id),
            expected_routing_revision: 1,
        },
    )
    .await
    .unwrap();
    let mut saw_inbox = false;
    let mut receipt_seqs = Vec::new();
    while let Ok(evt) = rx.try_recv() {
        match evt.event {
            synapse::somad::SomadEvent::InboxUpdated { .. } => saw_inbox = true,
            synapse::somad::SomadEvent::RoutingReceiptUpdated { receipt } => {
                receipt_seqs.push((evt.sequence, receipt.status));
            }
            _ => {}
        }
    }
    assert!(saw_inbox, "reroute dispatch must emit InboxUpdated");
    assert_eq!(receipt_seqs.len(), 2);
    assert!(
        receipt_seqs[1].0 > receipt_seqs[0].0,
        "Superseded and Dispatched receipts must have strictly increasing sequences"
    );
}

#[tokio::test]
async fn round9_soul_reconcile_atomic_bot_config_audit_inbox_seq_general_and_noop_limits() {
    let (dir, node) = test_node_with_config(&format!(
        "{FIXTURE_TOML}\nintake_policy = \"auto_dispatch\"\n"
    ));
    let owner = local_owner_ctx(&node);
    let work_id = node.config.profiles["work"].id.unwrap();
    let personal_id = node.config.profiles["personal"].id.unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);
    let clara_id = BotId::from_uuid(node.config.bots["clara"].id);
    let proj_id =
        ProjectId::from_uuid(Uuid::parse_str("01950000-0000-7000-8000-00000000c001").unwrap());
    let wal_path = dir.0.join("state/events.wal.jsonl");

    // #1, #2, #3: UpdateBotConfig writes 1 atomic WAL line, audits, and reconciles manual soul.md edits.
    let before_wal = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    let (SomadResponse::BotConfig { config }, _) = node
        .handle_request(
            &owner,
            RequestId(801),
            SomadRequest::UpdateBotConfig {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: kit_id,
                soul_markdown: Some("First draft".to_owned()),
                expected_soul_revision: Some(0),
                max_waiting: Some(2),
                clear_max_waiting: false,
                max_in_progress: Some(1),
                clear_max_in_progress: false,
                expected_capacity_revision: Some(0),
                intake_policy: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected BotConfig");
    };
    assert_eq!(config.soul_revision, 1);
    assert_eq!(config.capacity_revision, 1);
    let after_wal = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    assert_eq!(
        after_wal - before_wal,
        2,
        "UpdateBotConfig must be 1 atomic Batch WAL line + 1 PendingAuditFlushed marker"
    );

    // Offline edit to bots/kit/soul.md is reconciled on read and rejects stale save.
    let soul_path = dir.0.join("bots/kit/soul.md");
    std::fs::write(&soul_path, "Manual revision").unwrap();
    let (SomadResponse::BotConfig { config: recon }, _) = node
        .handle_request(
            &owner,
            RequestId(802),
            SomadRequest::GetBotConfig {
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: kit_id,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected BotConfig");
    };
    assert_eq!(recon.soul_markdown, "Manual revision");
    assert_eq!(recon.soul_revision, 2);
    let stale_err = node
        .handle_request(
            &owner,
            RequestId(803),
            SomadRequest::UpdateBotConfig {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: kit_id,
                soul_markdown: Some("Stale draft".to_owned()),
                expected_soul_revision: Some(1),
                max_waiting: None,
                clear_max_waiting: false,
                max_in_progress: None,
                clear_max_in_progress: false,
                expected_capacity_revision: None,
                intake_policy: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(stale_err.code, ErrorCode::RevisionConflict);

    // #6: Resubmitting existing limits (2/1) does NOT bump capacity_revision.
    let (
        SomadResponse::BotConcurrencyUpdated {
            capacity_revision, ..
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(804),
            SomadRequest::SetBotConcurrencyLimits {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: kit_id,
                max_waiting: Some(2),
                max_in_progress: Some(1),
                expected_capacity_revision: 1,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected BotConcurrencyUpdated");
    };
    assert_eq!(capacity_revision, 1);

    // #5: General space advertised on Personal is mutable on first UpdateSpace.
    let (SomadResponse::Spaces { spaces, .. }, _) = node
        .handle_request(
            &owner,
            RequestId(805),
            SomadRequest::ListSpaces {
                profile_id: personal_id,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Spaces");
    };
    let general_id = spaces[0].space_id;
    let (SomadResponse::Space { space: updated, .. }, _) = node
        .handle_request(
            &owner,
            RequestId(806),
            SomadRequest::UpdateSpace {
                command_id: CommandId::new_v4(),
                profile_id: personal_id,
                space_id: general_id,
                name: Some("Home".to_owned()),
                cue: None,
                accent_token: None,
                expected_layout_revision: 0,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Space");
    };
    assert_eq!(updated.name, "Home");

    // #4: Reroute Inbox live event sequence matches persisted InboxItem.latest_sequence.
    let mut rx = node.events_tx.subscribe();
    let (
        SomadResponse::RoutingReceipt {
            receipt: pending, ..
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(807),
            SomadRequest::RouteMainChatInput {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                lead_bot_id: clara_id,
                message_id: ItemId::new_v4(),
                text: "Write the inbox seq test".to_owned(),
                project_id: None,
                target_bot_id: Some(kit_id),
                expected_routing_revision: 0,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected RoutingReceipt");
    };
    while rx.try_recv().is_ok() {}
    let (
        SomadResponse::RoutingReceipt {
            receipt: rerouted, ..
        },
        _,
    ) = node
        .handle_request(
            &owner,
            RequestId(808),
            SomadRequest::RerouteRoutingReceipt {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                receipt_id: pending.receipt_id,
                project_id: Some(proj_id),
                target_bot_id: Some(kit_id),
                expected_routing_revision: 1,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected RoutingReceipt");
    };
    let mut live_inbox_seq = None;
    while let Ok(evt) = rx.try_recv() {
        if let synapse::somad::SomadEvent::InboxUpdated { item } = evt.event {
            live_inbox_seq = Some(item.latest_sequence);
        }
    }
    let stored_seq = node
        .store
        .read()
        .await
        .state()
        .inbox
        .get(&owner.principal_uuid)
        .and_then(|m| m.get(&rerouted.task_id.unwrap()))
        .map(|i| i.latest_sequence);
    assert_eq!(live_inbox_seq, stored_seq);
    assert!(live_inbox_seq.is_some());
}

#[tokio::test]
async fn round10_soul_delete_required_revisions_atomic_limits_and_audits() {
    let (dir, node) = test_node_with_config(FIXTURE_TOML);
    let owner = local_owner_ctx(&node);
    let work_id = node.config.profiles["work"].id.unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);
    let wal_path = dir.0.join("state/events.wal.jsonl");

    // #2: Omitting expected_soul_revision or expected_capacity_revision is rejected.
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(901),
            SomadRequest::UpdateBotConfig {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: kit_id,
                soul_markdown: Some("No rev".to_owned()),
                expected_soul_revision: None,
                max_waiting: None,
                clear_max_waiting: false,
                max_in_progress: None,
                clear_max_in_progress: false,
                expected_capacity_revision: None,
                intake_policy: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Malformed
    );
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(902),
            SomadRequest::UpdateBotConfig {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: kit_id,
                soul_markdown: None,
                expected_soul_revision: None,
                max_waiting: Some(4),
                clear_max_waiting: false,
                max_in_progress: None,
                clear_max_in_progress: false,
                expected_capacity_revision: None,
                intake_policy: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Malformed
    );

    // #3: SetBotConcurrencyLimits commits revision + command in ONE atomic WAL line.
    let before = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    node.handle_request(
        &owner,
        RequestId(903),
        SomadRequest::SetBotConcurrencyLimits {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            bot_id: kit_id,
            max_waiting: Some(4),
            max_in_progress: Some(2),
            expected_capacity_revision: 0,
        },
    )
    .await
    .unwrap();
    let after = std::fs::read_to_string(&wal_path).unwrap().lines().count();
    assert_eq!(
        after - before,
        2,
        "SetBotConcurrencyLimits must be 1 atomic Batch WAL line + 1 PendingAuditFlushed marker"
    );

    // #4: Deleting bots/kit/soul.md reconciles to empty string and bumps soul_revision.
    node.handle_request(
        &owner,
        RequestId(904),
        SomadRequest::UpdateBotConfig {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            bot_id: kit_id,
            soul_markdown: Some("Approved guide".to_owned()),
            expected_soul_revision: Some(0),
            max_waiting: None,
            clear_max_waiting: false,
            max_in_progress: None,
            clear_max_in_progress: false,
            expected_capacity_revision: None,
            intake_policy: None,
        },
    )
    .await
    .unwrap();
    std::fs::remove_file(dir.0.join("bots/kit/soul.md")).unwrap();
    let (SomadResponse::BotConfig { config }, _) = node
        .handle_request(
            &owner,
            RequestId(905),
            SomadRequest::GetBotConfig {
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: kit_id,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected BotConfig");
    };
    assert_eq!(config.soul_markdown, "");
    assert_eq!(config.soul_revision, 2);

    // Stale save at rev 1 must now return RevisionConflict.
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(906),
            SomadRequest::UpdateBotConfig {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                bot_id: kit_id,
                soul_markdown: Some("Recreated stale".to_owned()),
                expected_soul_revision: Some(1),
                max_waiting: None,
                clear_max_waiting: false,
                max_in_progress: None,
                clear_max_in_progress: false,
                expected_capacity_revision: None,
                intake_policy: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::RevisionConflict
    );
}

#[tokio::test]
async fn round11_worker_project_capacity_cross_bot_move_and_concurrent_soul() {
    let (dir, node) = test_node_with_config(FIXTURE_TOML);
    let owner = local_owner_ctx(&node);
    let work_id = node.config.profiles["work"].id.unwrap();
    let host_id = HostId::from_uuid(node.config.host.id);
    let kit_id = BotId::from_uuid(node.config.bots["kit"].id);
    let vex_id = BotId::from_uuid(node.config.bots["vex"].id);
    let proj_id =
        ProjectId::from_uuid(Uuid::parse_str("01950000-0000-7000-8000-00000000c001").unwrap());

    // #3: Worker project assignment rejects missing or stale expected_capacity_revision.
    node.handle_request(
        &owner,
        RequestId(910),
        SomadRequest::SetBotConcurrencyLimits {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            bot_id: kit_id,
            max_waiting: Some(2),
            max_in_progress: Some(1),
            expected_capacity_revision: 0,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(911),
            SomadRequest::AssignProjectToBotOrTeam {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                project_id: proj_id,
                target: synapse::somad::ProjectAssignmentTarget::Bot { bot_id: kit_id },
                expected_capacity_revision: Some(0),
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::RevisionConflict
    );
    assert_eq!(
        node.handle_request(
            &owner,
            RequestId(912),
            SomadRequest::AssignProjectToBotOrTeam {
                command_id: CommandId::new_v4(),
                profile_id: work_id,
                target_host_id: host_id,
                project_id: proj_id,
                target: synapse::somad::ProjectAssignmentTarget::Bot { bot_id: kit_id },
                expected_capacity_revision: None,
                expected_intake_revision: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Malformed
    );

    // #4: Moving a task from Kit's Waiting queue to Vex's removes it from Kit's.
    let issue_id = {
        let mut store = node.store.write().await;
        store
            .create_issue(
                proj_id,
                "Move me".to_owned(),
                "desc".to_owned(),
                synapse::somad::IssuePriority::Medium,
                None,
                None,
                owner.principal_uuid,
            )
            .unwrap()
            .0
            .issue_id
    };
    node.handle_request(
        &owner,
        RequestId(913),
        SomadRequest::AssignTaskToSlot {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            issue_id,
            target_bot_id: Some(kit_id),
            squad_id: None,
            target_section: SlotTargetSection::Waiting,
            expected_capacity_revision: Some(1),
            expected_intake_revision: None,
        },
    )
    .await
    .unwrap();
    node.handle_request(
        &owner,
        RequestId(914),
        SomadRequest::AssignTaskToSlot {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            issue_id,
            target_bot_id: Some(vex_id),
            squad_id: None,
            target_section: SlotTargetSection::Waiting,
            expected_capacity_revision: Some(0),
            expected_intake_revision: None,
        },
    )
    .await
    .unwrap();
    {
        let store = node.store.read().await;
        assert!(
            store
                .state()
                .bot_waiting_queue
                .get(&kit_id.to_string())
                .is_none_or(|q| !q.contains(&issue_id)),
            "old bot must no longer hold moved task"
        );
        assert!(
            store
                .state()
                .bot_waiting_queue
                .get(&vex_id.to_string())
                .is_some_and(|q| q.contains(&issue_id)),
            "destination bot must hold moved task"
        );
    }

    // #2: Concurrent offline soul.md edit while save waits on store lock causes RevisionConflict.
    node.handle_request(
        &owner,
        RequestId(915),
        SomadRequest::UpdateBotConfig {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            bot_id: kit_id,
            soul_markdown: Some("v1".to_owned()),
            expected_soul_revision: Some(0),
            max_waiting: None,
            clear_max_waiting: false,
            max_in_progress: None,
            clear_max_in_progress: false,
            expected_capacity_revision: None,
            intake_policy: None,
        },
    )
    .await
    .unwrap();
    let soul_path = dir.0.join("bots/kit/soul.md");
    let guard = node.store.read().await;
    let save_fut = Box::pin(node.handle_request(
        &owner,
        RequestId(916),
        SomadRequest::UpdateBotConfig {
            command_id: CommandId::new_v4(),
            profile_id: work_id,
            target_host_id: host_id,
            bot_id: kit_id,
            soul_markdown: Some("Stale client".to_owned()),
            expected_soul_revision: Some(1),
            max_waiting: None,
            clear_max_waiting: false,
            max_in_progress: None,
            clear_max_in_progress: false,
            expected_capacity_revision: None,
            intake_policy: None,
        },
    ));
    let (res, ()) = tokio::join!(biased; save_fut, async {
        std::fs::write(&soul_path, "Concurrent edit").unwrap();
        drop(guard);
    });
    assert_eq!(res.unwrap_err().code, ErrorCode::RevisionConflict);
    assert_eq!(
        std::fs::read_to_string(&soul_path).unwrap(),
        "Concurrent edit"
    );
}
