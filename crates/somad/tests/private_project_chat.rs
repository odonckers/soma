use somad::authz::CompiledPolicy;
use somad::config::{default_personal_config_toml, load_or_create_owner, parse_config};
use somad::store::EventStore;
use synapse::visibility::ConnectionRole;
use uuid::Uuid;

#[test]
fn private_project_chat_lead_resolution_tracks_declared_squads_and_delegators() {
    let tmp = std::env::temp_dir().join(format!("soma-projchat-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let owner = load_or_create_owner(&tmp).unwrap();
    let base = default_personal_config_toml(&tmp, "local")
        + r#"
[bots.second]
id = "eb0ffd52-bebd-4bf4-8bcb-d9e881f3975d"
contact = "private"
tier_ceiling = "act"
[workspaces.demo]
display_name = "Demo"
[projects.alpha]
workspace = "demo"
key_prefix = "ALPHA"
name = "Alpha"
"#;

    // 1. Changing the sole squad leader from chief -> second -> removed must never stick to chief.
    for (i, leader) in ["chief", "second", "none"].iter().enumerate() {
        let mut raw = base.clone();
        if *leader != "none" {
            raw.push_str("\n[squads.team]\nname='Team'\nworkspace='demo'\nleader='");
            raw.push_str(leader);
            raw.push_str("'\n");
        }
        let cfg = parse_config(&raw).unwrap();
        let policy = CompiledPolicy::compile(&cfg, Some(&owner), i as u64 + 1).unwrap();
        let mut store = EventStore::open(&tmp).unwrap();
        store.bootstrap_from_config(&cfg).unwrap();
        let s = store.state();
        let p = s.projects.values().find(|p| p.name == "Alpha").unwrap();
        let resolved = policy
            .resolve_project_lead_bot(p.project_id, p.workspace_id, &s.squads)
            .map(|b| b.slug.as_str());
        let expected = (*leader != "none").then_some(*leader);
        assert_eq!(resolved, expected, "restart step {i}");
    }

    // 2. Delegated actor ∩ delegator authorization denies when delegator lacks chat grant.
    let cfg = parse_config(
        &(base
            + r#"
[principals.guest]
id = "22222222-2222-4222-8222-222222222222"
kind = "human"
display_name = "Guest"
[squads.team]
name = "Team"
workspace = "demo"
leader = "chief"
"#),
    )
    .unwrap();
    let policy = CompiledPolicy::compile(&cfg, Some(&owner), 10).unwrap();
    let store = EventStore::open(&tmp).unwrap();
    let s = store.state();
    let p = s.projects.values().find(|p| p.name == "Alpha").unwrap();
    let owner_principal = policy.human_principal("owner").unwrap();
    let guest_principal = policy.human_principal("guest").unwrap();
    assert!(
        policy
            .authorize_project_chat(
                &ConnectionRole::Operator,
                &owner_principal,
                &[],
                p.project_id,
                p.workspace_id,
                &s.squads,
            )
            .is_some()
    );
    assert!(
        policy
            .authorize_project_chat(
                &ConnectionRole::Operator,
                &owner_principal,
                &[guest_principal],
                p.project_id,
                p.workspace_id,
                &s.squads,
            )
            .is_none()
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn delegated_request_path_enforces_actor_intersection_delegator() {
    use somad::server::{ConnectionContext, SomadNode};
    use std::time::Duration;
    use synapse::error::ErrorCode;
    use synapse::ids::{CommandId, RequestId};
    use synapse::somad::{SomadRequest, SomadResponse};
    use synapse::visibility::TransportTrust;

    let tmp = std::env::temp_dir().join(format!("soma-projchat-deleg-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let raw = default_personal_config_toml(&tmp, "local")
        + r#"
[principals.guest]
id = "22222222-2222-4222-8222-222222222222"
kind = "human"
display_name = "Guest"
[workspaces.demo]
display_name = "Demo"
[projects.alpha]
workspace = "demo"
key_prefix = "ALPHA"
name = "Alpha"
"#;
    let cfg = parse_config(&raw).unwrap();
    let node = SomadNode::open(cfg, &tmp, tmp.clone(), None, Duration::from_millis(10)).unwrap();
    let policy = node.policy.read().await.clone();
    let owner_principal = policy.human_principal("owner").unwrap();
    let guest_principal = policy.human_principal("guest").unwrap();
    let pid = {
        let store = node.store.read().await;
        store
            .state()
            .projects
            .values()
            .find(|p| p.name == "Alpha")
            .unwrap()
            .project_id
    };

    let owner_ctx = ConnectionContext {
        trust: TransportTrust::LocalUnixOwner,
        role: ConnectionRole::Operator,
        principal_id: "human:owner".to_owned(),
        principal_uuid: owner_principal.id,
        scoped_bot: None,
        delegators: Vec::new(),
    };
    let delegated_ctx = ConnectionContext {
        delegators: vec![guest_principal],
        ..owner_ctx.clone()
    };

    // Un-delegated owner resolves and persists a private project thread.
    let resp = node
        .request_with_context(
            &owner_ctx,
            RequestId(1),
            SomadRequest::ResolveProjectChat { project_id: pid },
        )
        .await
        .unwrap();
    let thread_id = match resp {
        SomadResponse::ProjectChat {
            binding: Some(b),
            session: Some(_),
            ..
        } => b.thread_id,
        other => panic!("expected verified binding, got {other:?}"),
    };

    // Same actor with ungranted delegator gets None on ResolveProjectChat
    // and NotFound on GetThreadHistory and SendChatMessage.
    let deleg_resp = node
        .request_with_context(
            &delegated_ctx,
            RequestId(2),
            SomadRequest::ResolveProjectChat { project_id: pid },
        )
        .await
        .unwrap();
    assert!(matches!(
        deleg_resp,
        SomadResponse::ProjectChat {
            binding: None,
            session: None,
            ..
        }
    ));
    let hist_err = node
        .request_with_context(
            &delegated_ctx,
            RequestId(3),
            SomadRequest::GetThreadHistory {
                thread_id,
                before: None,
                limit: 10,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(hist_err.code, ErrorCode::NotFound);

    let send_err = node
        .request_with_context(
            &delegated_ctx,
            RequestId(4),
            SomadRequest::SendChatMessage {
                command_id: CommandId::new_v7(),
                thread_id,
                text: "blocked".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(send_err.code, ErrorCode::NotFound);

    let _ = std::fs::remove_dir_all(&tmp);
}
