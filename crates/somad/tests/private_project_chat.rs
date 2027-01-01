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
        capabilities: somad::server::somad_offered_capabilities(),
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
                mentions: Vec::new(),
                reply_to_turn_id: None,
                delivery_mode: synapse::somad::ChatDeliveryMode::Queue,
                target_turn_id: None,
                human_only: false,
                expected_roster_revision: None,
                expected_settings_revision: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(send_err.code, ErrorCode::NotFound);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scoped_bot_terminology_gateway_binds_active_turn_and_forwards_peer_taint() {
    use somad::authz::{AuthPrincipal, ScopeAssertion};
    use somad::config::SomadConfig;
    use somad::engram_bridge::EngramConnector;
    use somad::server::{ActiveBotTurn, ConnectionContext, SomadNode};
    use std::collections::BTreeSet;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use synapse::engram::{SensitiveTag, TaintLabel, VaultId};
    use synapse::error::ErrorCode;
    use synapse::ids::{AgentSlug, CommandId, HostId, RequestId, TurnId};
    use synapse::somad::{
        EngramDocGatewayRequest, EngramTerminologyGatewayRequest, SomadRequest, SomadResponse,
    };
    use synapse::visibility::ConnectionRole;
    use synapse::visibility::TransportTrust;

    struct RecordingEngram(Arc<Mutex<Vec<ScopeAssertion>>>);

    impl EngramConnector for RecordingEngram {
        fn gateway<'a>(
            &'a self,
            _req: EngramDocGatewayRequest,
            _assertion: ScopeAssertion,
        ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
            Box::pin(async { Err(ErrorCode::EngramUnavailable) })
        }

        fn terminology_gateway<'a>(
            &'a self,
            req: EngramTerminologyGatewayRequest,
            assertion: ScopeAssertion,
        ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
            Box::pin(async move {
                self.terminology_gateway_detailed(req, assertion)
                    .await
                    .map_err(|(c, _)| c)
            })
        }

        fn terminology_gateway_detailed<'a>(
            &'a self,
            _req: EngramTerminologyGatewayRequest,
            assertion: ScopeAssertion,
        ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, (ErrorCode, String)>> + Send + 'a>>
        {
            let recorded = Arc::clone(&self.0);
            Box::pin(async move {
                let is_peer_tainted = assertion
                    .taint
                    .as_ref()
                    .is_some_and(|t| t.sensitive_tags.contains(&SensitiveTag::PeerTainted));
                recorded.lock().unwrap().push(assertion);
                if is_peer_tainted {
                    Err((
                        ErrorCode::Forbidden,
                        "peer_tainted bot turn cannot write terminology".to_owned(),
                    ))
                } else {
                    Err((
                        ErrorCode::Forbidden,
                        "approval attestation required".to_owned(),
                    ))
                }
            })
        }

        fn invalidate_policy_generation<'a>(
            &'a self,
            _issuer: HostId,
            _min_generation: u64,
        ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
            Box::pin(async { true })
        }
    }

    let tmp = std::env::temp_dir().join(format!("soma-bot-taint-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let host_id = Uuid::new_v4();
    let lead_id = Uuid::new_v4();
    let cfg: SomadConfig = toml::from_str(&format!(
        r#"
schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "home"
key_file = "{}/keys/host.ed25519"
listen_unix = "{}/run/somad.sock"
listen_tcp = []

[defaults]
max_hops = 4
worker_max_depth = 3
workers_per_task = 32

[engram]
mode = "disabled"

[bots.lead]
id = "{lead_id}"
contact = "public"
tier_ceiling = "act"

[bots.lead.vaults]
"vault:global" = ["read", "write", "prime"]
"#,
        tmp.display(),
        tmp.display()
    ))
    .unwrap();

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let node = SomadNode::open(
        cfg,
        &tmp,
        tmp.clone(),
        Some(Arc::new(RecordingEngram(Arc::clone(&recorded)))),
        Duration::ZERO,
    )
    .unwrap();
    let owner = node.owner.as_ref().unwrap().owner_id;
    let owner_principal = AuthPrincipal::local_human(host_id, owner);
    let bot_ctx = ConnectionContext {
        trust: TransportTrust::LocalUnixScoped,
        role: ConnectionRole::Agent,
        principal_id: "bot:lead".to_owned(),
        principal_uuid: lead_id,
        scoped_bot: Some(AgentSlug::parse("lead").unwrap()),
        delegators: Vec::new(),
        capabilities: somad::server::somad_offered_capabilities(),
    };
    let upsert = || {
        SomadRequest::EngramTerminologyGateway(EngramTerminologyGatewayRequest::UpsertTerm {
            command_id: CommandId::new_v7(),
            vault_id: VaultId::from_uuid(Uuid::new_v5(&host_id, b"vault:global")),
            term_id: None,
            base_revision: None,
            term: "PeerTerm".to_owned(),
            aliases: None,
            definition: "Must be blocked when peer tainted".to_owned(),
            markdown_body: None,
            examples: None,
            acronym: None,
            see_also: None,
            case_sensitive: None,
            classification: None,
            audience: None,
            approval_id: None,
            profile_id: None,
        })
    };

    // 1. Scoped bot without an active server-held turn fails closed.
    let err_no_turn = node
        .request_with_context(&bot_ctx, RequestId(1), upsert())
        .await
        .unwrap_err();
    assert_eq!(err_no_turn.code, ErrorCode::Forbidden);
    assert!(recorded.lock().unwrap().is_empty());
    assert!(node.store.read().await.state().approvals.is_empty());

    // 2. Scoped bot bound to a peer-tainted active turn forwards turn_id, viewers, and taint;
    //    produces Forbidden with zero approvals created.
    let turn_id = TurnId::new_v4();
    let viewers: BTreeSet<AuthPrincipal> = [owner_principal].into_iter().collect();
    let mut tags = BTreeSet::new();
    tags.insert(SensitiveTag::PeerTainted);
    node.active_bot_turns.lock().await.insert(
        lead_id,
        vec![ActiveBotTurn {
            turn_id,
            viewers,
            delegators: vec![owner_principal],
            workspace_id: None,
            taint: TaintLabel {
                conf_audience: [format!("person:{owner}")].into_iter().collect(),
                integrity_tier: synapse::engram::IntegrityTier::T1VerifiedHuman,
                sensitive_tags: tags,
            },
        }],
    );
    let err_tainted = node
        .request_with_context(&bot_ctx, RequestId(2), upsert())
        .await
        .unwrap_err();
    assert_eq!(err_tainted.code, ErrorCode::Forbidden);
    assert!(err_tainted.message.contains("peer_tainted"));
    let assertion = {
        let captured = recorded.lock().unwrap();
        assert_eq!(captured.len(), 1);
        captured[0].clone()
    };
    assert_eq!(assertion.turn_id, turn_id.as_uuid());
    assert!(assertion.channel_viewers.contains(&owner));
    assert!(
        assertion
            .taint
            .as_ref()
            .is_some_and(|t| t.sensitive_tags.contains(&SensitiveTag::PeerTainted))
    );
    assertion
        .verify(
            &node.signing_key.verifying_key(),
            1,
            somad::fs_util::now_unix_secs(),
        )
        .unwrap();
    assert!(node.store.read().await.state().approvals.is_empty());

    // 3. When two concurrent turns are active for the same bot, gateway fails closed
    //    with Forbidden instead of silently selecting the newest turn.
    let second_turn_id = TurnId::new_v4();
    node.active_bot_turns
        .lock()
        .await
        .entry(lead_id)
        .or_default()
        .push(ActiveBotTurn {
            turn_id: second_turn_id,
            viewers: [owner_principal].into_iter().collect(),
            delegators: vec![owner_principal],
            workspace_id: None,
            taint: TaintLabel::default(),
        });
    let err_ambiguous = node
        .request_with_context(&bot_ctx, RequestId(3), upsert())
        .await
        .unwrap_err();
    assert_eq!(err_ambiguous.code, ErrorCode::Forbidden);
    assert!(err_ambiguous.message.contains("ambiguous active bot turn"));
    assert_eq!(recorded.lock().unwrap().len(), 1);
    assert!(node.store.read().await.state().approvals.is_empty());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn same_bot_concurrent_chats_and_issue_run_serialize_and_preserve_turn_context() {
    use somad::authz::ScopeAssertion;
    use somad::config::{default_personal_config_toml, parse_config};
    use somad::engram_bridge::{
        EngramConnector, PostTurnWritebackInput, PrimeTurnInput, TurnPrimeOutcome,
    };
    use somad::server::{ConnectionContext, SomadNode, somad_offered_capabilities};
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::os::unix::fs::PermissionsExt;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use synapse::error::ErrorCode;
    use synapse::ids::{AgentSlug, BotId, CommandId, HostId, RequestId, TurnId, WorkspaceId};
    use synapse::somad::{
        EngramDocGatewayRequest, EngramTerminologyGatewayRequest, IssuePriority, RunState,
        SomadRequest, SomadResponse,
    };
    use synapse::visibility::{ConnectionRole, TransportTrust};

    #[derive(Default)]
    struct RecordedCalls {
        primed: BTreeMap<String, (TurnId, Option<WorkspaceId>)>,
        lookups: Vec<(String, TurnId, Option<WorkspaceId>)>,
        writebacks: Vec<(String, TurnId, Option<WorkspaceId>)>,
    }

    struct RecordingEngram(Arc<Mutex<RecordedCalls>>);

    impl EngramConnector for RecordingEngram {
        fn gateway<'a>(
            &'a self,
            _req: EngramDocGatewayRequest,
            _assertion: ScopeAssertion,
        ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
            Box::pin(async { Err(ErrorCode::EngramUnavailable) })
        }

        fn invalidate_policy_generation<'a>(
            &'a self,
            _issuer: HostId,
            _min_generation: u64,
        ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
            Box::pin(async { true })
        }

        fn prime_turn<'a>(
            &'a self,
            input: PrimeTurnInput,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<TurnPrimeOutcome, engram_client::ClientError>>
                    + Send
                    + 'a,
            >,
        > {
            let label = match input.event_text.as_str() {
                "FIRST" => "A",
                "SECOND" => "B",
                _ => "C",
            }
            .to_owned();
            self.0
                .lock()
                .unwrap()
                .primed
                .insert(label, (input.turn_id, input.workspace_id));
            Box::pin(async move {
                Ok(TurnPrimeOutcome::Degraded {
                    reason: "fixture".to_owned(),
                    elapsed: Duration::ZERO,
                    assembled_prompt: input.event_text,
                })
            })
        }

        fn writeback_turn<'a>(
            &'a self,
            input: PostTurnWritebackInput,
        ) -> Pin<
            Box<dyn Future<Output = Result<Vec<String>, engram_client::ClientError>> + Send + 'a>,
        > {
            self.0.lock().unwrap().writebacks.push((
                input.reply_text.trim().to_owned(),
                TurnId::from_uuid(input.turn_id.as_uuid()),
                input.workspace_id,
            ));
            Box::pin(async { Ok(Vec::new()) })
        }

        fn terminology_gateway<'a>(
            &'a self,
            req: EngramTerminologyGatewayRequest,
            assertion: ScopeAssertion,
        ) -> Pin<Box<dyn Future<Output = Result<SomadResponse, ErrorCode>> + Send + 'a>> {
            let EngramTerminologyGatewayRequest::LookupTerm {
                term: Some(term), ..
            } = req
            else {
                panic!("expected LookupTerm");
            };
            self.0.lock().unwrap().lookups.push((
                term,
                TurnId::from_uuid(assertion.turn_id),
                assertion.workspace_id,
            ));
            Box::pin(async {
                Ok(SomadResponse::GatewayTermLookup {
                    effective: None,
                    shadowed: Vec::new(),
                })
            })
        }
    }

    let tmp = std::env::temp_dir().join(format!("soma-queued-turns-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let stub = tmp.join("stub");
    std::fs::write(
        &stub,
        r#"#!/usr/bin/env python3
import json, sys, time
from pathlib import Path
p = Path(__file__).parent
prompt = sys.stdin.read()
label = "A" if "FIRST" in prompt else "B" if "SECOND" in prompt else "C"
(p / (label + ".ready")).touch()
for _ in range(1000):
    if (p / (label + ".go")).exists():
        break
    time.sleep(0.01)
print(json.dumps({"type": "delta", "text": label}))
print('{"type":"result","usage":{"input_tokens":1,"output_tokens":1}}')
(p / (label + ".done")).touch()
"#,
    )
    .unwrap();
    let mut perms = std::fs::metadata(&stub).unwrap().permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(&stub, perms).unwrap();

    let raw = default_personal_config_toml(&tmp, "local").replace("\"managed\"", "\"disabled\"")
        + &format!(
            r#"
profile = "fixture"
[profiles.fixture]
harness = "claude_code"
[profiles.fixture.provider]
command = "{}"
[workspaces.demo]
display_name = "Demo"
[projects.alpha]
workspace = "demo"
key_prefix = "ALPHA"
name = "Alpha"
[squads.team]
workspace = "demo"
leader = "chief"
name = "Team"
"#,
            stub.display()
        );
    let cfg = parse_config(&raw).unwrap();
    let bot = cfg.bots["chief"].id;
    let recorded = Arc::new(Mutex::new(RecordedCalls::default()));
    let node = SomadNode::open(
        cfg,
        &tmp,
        tmp.clone(),
        Some(Arc::new(RecordingEngram(Arc::clone(&recorded)))),
        Duration::ZERO,
    )
    .unwrap();
    let owner = ConnectionContext {
        trust: TransportTrust::LocalUnixOwner,
        role: ConnectionRole::Operator,
        principal_id: "human:owner".to_owned(),
        principal_uuid: node.owner.as_ref().unwrap().owner_id,
        scoped_bot: None,
        delegators: Vec::new(),
        capabilities: somad_offered_capabilities(),
    };
    let agent = ConnectionContext {
        trust: TransportTrust::LocalUnixScoped,
        role: ConnectionRole::Agent,
        principal_id: "bot:chief".to_owned(),
        principal_uuid: bot,
        scoped_bot: Some(AgentSlug::parse("chief").unwrap()),
        delegators: Vec::new(),
        capabilities: somad_offered_capabilities(),
    };
    let (project_id, standing) = {
        let s = node.store.read().await;
        (
            *s.state().projects.keys().next().unwrap(),
            *s.state().sessions.keys().next().unwrap(),
        )
    };
    let SomadResponse::ProjectChat {
        binding: Some(binding),
        ..
    } = node
        .request_with_context(
            &owner,
            RequestId(1),
            SomadRequest::ResolveProjectChat { project_id },
        )
        .await
        .unwrap()
    else {
        panic!("expected project chat binding");
    };
    let project = binding.thread_id;
    let SomadResponse::Issue { issue } = node
        .request_with_context(
            &owner,
            RequestId(2),
            SomadRequest::CreateIssue {
                command_id: CommandId::new_v7(),
                project_id,
                title: "work".to_owned(),
                description: "fixture".to_owned(),
                priority: IssuePriority::Medium,
                parent_id: None,
                stage: None,
                labels: Vec::new(),
                human_assignees: Vec::new(),
                bot_assignee: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected issue");
    };

    // Submit A, B, and issue run C concurrently for the same bot.
    node.request_with_context(
        &owner,
        RequestId(3),
        SomadRequest::SendChatMessage {
            command_id: CommandId::new_v7(),
            thread_id: standing,
            text: "FIRST".to_owned(),
            mentions: Vec::new(),
            reply_to_turn_id: None,
            delivery_mode: synapse::somad::ChatDeliveryMode::Queue,
            target_turn_id: None,
            human_only: false,
            expected_roster_revision: None,
            expected_settings_revision: None,
        },
    )
    .await
    .unwrap();
    node.request_with_context(
        &owner,
        RequestId(4),
        SomadRequest::SendChatMessage {
            command_id: CommandId::new_v7(),
            thread_id: project,
            text: "SECOND".to_owned(),
            mentions: Vec::new(),
            reply_to_turn_id: None,
            delivery_mode: synapse::somad::ChatDeliveryMode::Queue,
            target_turn_id: None,
            human_only: false,
            expected_roster_revision: None,
            expected_settings_revision: None,
        },
    )
    .await
    .unwrap();
    let SomadResponse::Run { run } = node
        .request_with_context(
            &owner,
            RequestId(5),
            SomadRequest::StartRun {
                command_id: CommandId::new_v7(),
                issue_id: issue.issue_id,
                bot_id: BotId::from_uuid(bot),
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected run");
    };

    let wait_for = |name: &str| {
        let path = tmp.join(name);
        async move {
            tokio::time::timeout(Duration::from_secs(6), async {
                while !path.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("timed out waiting for fixture file");
        }
    };

    // Verify each queued execution completes its lookup with zero overlap, then release it.
    let mut done_labels = Vec::new();
    for step in 0..3 {
        let ready = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                for label in ["A", "B", "C"] {
                    if !done_labels.contains(&label) && tmp.join(format!("{label}.ready")).exists()
                    {
                        return label;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("next queued turn did not start");
        for other in ["A", "B", "C"] {
            if other != ready && !done_labels.contains(&other) {
                assert!(
                    !tmp.join(format!("{other}.ready")).exists(),
                    "{other} started concurrently with {ready}"
                );
            }
        }
        node.request_with_context(
            &agent,
            RequestId(10 + step),
            SomadRequest::EngramTerminologyGateway(EngramTerminologyGatewayRequest::LookupTerm {
                term: Some(ready.to_owned()),
                workspace_id: None,
                vault_id: None,
                term_id: None,
                include_shadowed: false,
                profile_id: None,
            }),
        )
        .await
        .unwrap();
        std::fs::write(tmp.join(format!("{ready}.go")), "go").unwrap();
        wait_for(&format!("{ready}.done")).await;
        done_labels.push(ready);
    }

    tokio::time::timeout(Duration::from_secs(4), async {
        while matches!(
            node.store.read().await.state().runs[&run.run_id].state,
            RunState::Queued | RunState::Running
        ) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        while recorded.lock().unwrap().writebacks.len() < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let rec = recorded.lock().unwrap();
    assert_eq!(rec.primed.len(), 3);
    assert_eq!(rec.lookups.len(), 3);
    assert_eq!(rec.writebacks.len(), 3);
    for (label, tid, ws) in &rec.lookups {
        assert_eq!(Some((*tid, *ws)), rec.primed.get(label).copied());
    }
    for (label, tid, ws) in &rec.writebacks {
        assert_eq!(Some((*tid, *ws)), rec.primed.get(label).copied());
    }
    drop(rec);

    let _ = std::fs::remove_dir_all(&tmp);
}
