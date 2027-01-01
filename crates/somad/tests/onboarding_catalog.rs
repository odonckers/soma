#![allow(clippy::large_futures)]
//! End-to-end tests for `ADR-0009` pure XDG layout and `SOMA-SPEC-ONBOARDING`
//! invite lifecycle, secret hygiene, pre-filtered `Catalog`, and extension capability checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;

use somad::authz::{AuthContext, AuthPrincipal};
use somad::config::{
    default_cache_dir, default_config_dir, default_data_dir, default_personal_config_toml,
    default_runtime_dir, default_state_dir, default_xdg_config_path, load_or_create_owner,
    parse_config,
};
use somad::engram_bridge::DisabledEngramConnector;
use somad::fs_util::{format_unix_secs, now_unix_secs};
use somad::server::{ConnectionContext, SomadNode};
use synapse::engram::VaultPerm;
use synapse::error::ErrorCode;
use synapse::handshake::{Capability, validate_extension_capabilities};
use synapse::ids::{BotId, CommandId, HostId, RequestId};
use synapse::somad::{
    AuthorizedGrantSummary, EffectiveBotTierWire, EngramHealthStatus, InviteEnrollmentStatus,
    InviteReceiptStatus, SomadRequest, SomadResponse,
};
use synapse::visibility::{ConnectionRole, TransportTrust};
use uuid::Uuid;

fn test_node(tmp: &std::path::Path) -> Arc<SomadNode> {
    let host_id = Uuid::now_v7();
    let bot_pub = Uuid::now_v7();
    let bot_priv = Uuid::now_v7();
    let bot_int = Uuid::now_v7();
    let raw = format!(
        r#"schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "home-nas"
key_file = "{tmp}/keys/host.ed25519"
listen_unix = "{tmp}/run/somad.sock"
listen_tcp = []

[defaults]
max_hops = 4
worker_max_depth = 3
workers_per_task = 32

[engram]
mode = "disabled"
socket = "{tmp}/run/engramd.sock"

[bots.hearth]
id = "{bot_pub}"
contact = "public"
tier_ceiling = "chat"

[bots.secret-helper]
id = "{bot_priv}"
contact = "private"
tier_ceiling = "act"

[bots.internal-worker]
id = "{bot_int}"
contact = "internal"
tier_ceiling = "act"
"#,
        tmp = tmp.display(),
    );
    let cfg = parse_config(&raw).expect("valid config");
    SomadNode::open(
        cfg,
        tmp,
        tmp.to_path_buf(),
        Some(Arc::new(DisabledEngramConnector)),
        std::time::Duration::ZERO,
    )
    .expect("open SomadNode")
}

fn owner_ctx(node: &SomadNode) -> ConnectionContext {
    let owner = load_or_create_owner(&node.state_dir).expect("owner");
    ConnectionContext {
        trust: TransportTrust::LocalUnixOwner,
        role: ConnectionRole::Operator,
        principal_id: format!("person:{}", owner.owner_id),
        principal_uuid: owner.owner_id,
        scoped_bot: None,
        delegators: vec![AuthPrincipal::local_human(
            node.config.host.id,
            owner.owner_id,
        )],
        capabilities: somad::server::somad_offered_capabilities(),
    }
}

#[test]
fn pure_xdg_paths_never_use_legacy_dot_soma() {
    let config_dir = default_config_dir();
    let data_dir = default_data_dir();
    let state_dir = default_state_dir();
    let cache_dir = default_cache_dir();
    let runtime_dir = default_runtime_dir();
    let cfg_path = default_xdg_config_path();

    assert!(config_dir.ends_with("soma"));
    assert!(data_dir.ends_with("soma"));
    assert!(state_dir.ends_with("soma"));
    assert!(cache_dir.ends_with("soma"));
    assert_eq!(cfg_path, config_dir.join("somad.toml"));
    assert!(
        !cfg_path.to_string_lossy().contains("/.soma/"),
        "must not fall back to legacy ~/.soma: {}",
        cfg_path.display()
    );
    assert!(
        runtime_dir.ends_with("soma") || runtime_dir.ends_with("soma/run"),
        "unexpected runtime dir: {}",
        runtime_dir.display()
    );
    let _ = default_personal_config_toml(&state_dir, "local");
}

#[test]
fn extension_capability_negotiation_fails_closed_without_policy_epoch_fence() {
    let missing_fence: BTreeSet<Capability> = [Capability::FederatedCatalog].into_iter().collect();
    assert_eq!(
        validate_extension_capabilities(&missing_fence),
        Err(ErrorCode::UnsupportedCapability)
    );

    let missing_fence_vault: BTreeSet<Capability> =
        [Capability::VaultOwnershipQuery].into_iter().collect();
    assert_eq!(
        validate_extension_capabilities(&missing_fence_vault),
        Err(ErrorCode::UnsupportedCapability)
    );

    let valid: BTreeSet<Capability> = [
        Capability::FederatedCatalog,
        Capability::VaultOwnershipQuery,
        Capability::PolicyEpochFence,
    ]
    .into_iter()
    .collect();
    assert_eq!(validate_extension_capabilities(&valid), Ok(()));
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn invite_lifecycle_redacts_secret_and_handles_expiry_retry_and_receipt() {
    let tmp = std::env::temp_dir().join(format!("soma-invite-test-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();

    let grants = AuthorizedGrantSummary {
        target_bots: vec!["hearth".to_owned()],
        allowed_actions: ["message", "catalog_read"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        max_tier: EffectiveBotTierWire::Chat,
        max_hops: 1,
        vault_ceiling: BTreeMap::from([(
            "recipes".to_owned(),
            BTreeSet::from([VaultPerm::Read, VaultPerm::Prime]),
        )]),
        expires_at: None,
    };

    // 1. Create invite and prove plaintext secret is NOT stored in invites.json.
    let (resp, _) = node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: Some("maya-mac".to_owned()),
                endpoint: "100.64.0.10:7444".to_owned(),
                preapproved_circles: vec!["circle:parents".to_owned()],
                preapproved_grants: grants.clone(),
                default_space_hint: None,
                expires_at: Some(format_unix_secs(now_unix_secs() + 600)),
                bound_invitee: None,
            },
        )
        .await
        .expect("create invite");
    let (invite_id, invite_token) = match resp {
        SomadResponse::InviteCreated {
            invite_id,
            invite_token,
            ..
        } => (invite_id, invite_token),
        other => panic!("unexpected response: {other:?}"),
    };
    let on_disk = fs::read_to_string(tmp.join("invites.json")).expect("invites.json exists");
    assert!(
        !on_disk.contains("spt_"),
        "plaintext spt_ secret must never be persisted to invites.json"
    );

    // 2. Reject UUIDv5 client CommandId at both wire deserialization and handler boundaries.
    let v5_uuid = Uuid::new_v5(&Uuid::NAMESPACE_DNS, b"bad");
    assert!(
        serde_json::from_value::<CommandId>(serde_json::json!(v5_uuid)).is_err(),
        "UUIDv5 CommandId must be rejected by deserializer"
    );
    let reserved_cmd = CommandId::derive_server(&node.config.host.id, b"reserved-v5");
    let err = node
        .handle_request(
            &ctx,
            RequestId(2),
            SomadRequest::AcceptInvite {
                command_id: reserved_cmd,
                invite_token: invite_token.clone(),
                target_profile_id: None,
            },
        )
        .await
        .expect_err("UUIDv5 must be rejected");
    assert_eq!(err.code, ErrorCode::ReservedCommandId);

    // 3. Accept valid invite -> Committed, grant_revision = 2, Active.
    let accept_cmd = CommandId::new_v4();
    let (accepted, _) = node
        .handle_request(
            &ctx,
            RequestId(3),
            SomadRequest::AcceptInvite {
                command_id: accept_cmd,
                invite_token: invite_token.clone(),
                target_profile_id: None,
            },
        )
        .await
        .expect("accept invite");
    let enrollment_id = match accepted {
        SomadResponse::InviteAccepted {
            enrollment_id,
            receipt_status,
            receipt_grant_revision,
            status,
            ..
        } => {
            assert_eq!(receipt_status, InviteReceiptStatus::Committed);
            assert_eq!(receipt_grant_revision, 2);
            assert_eq!(status, InviteEnrollmentStatus::Active);
            enrollment_id
        }
        other => panic!("unexpected response: {other:?}"),
    };

    // 4a. GetInviteReceipt BEFORE revoke returns Active (never falsely Revoked).
    let (receipt_active, _) = node
        .handle_request(
            &ctx,
            RequestId(4),
            SomadRequest::GetInviteReceipt {
                target_host_id: Some(HostId::from_uuid(node.config.host.id)),
                invite_token: None,
                invite_id,
                original_command_id: accept_cmd,
            },
        )
        .await
        .expect("get invite receipt active");
    match receipt_active {
        SomadResponse::InviteAccepted {
            enrollment_id: rid,
            receipt_status,
            status,
            current_authorized_grants,
            ..
        } => {
            assert_eq!(rid, enrollment_id);
            assert_eq!(receipt_status, InviteReceiptStatus::Committed);
            assert_eq!(status, InviteEnrollmentStatus::Active);
            assert_eq!(current_authorized_grants.len(), 1);
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // 4b. Explicit RevokeInvite flips GetInviteReceipt to Revoked + empty grants.
    let _ = node
        .handle_request(
            &ctx,
            RequestId(41),
            SomadRequest::RevokeInvite {
                command_id: CommandId::new_v4(),
                invite_id,
            },
        )
        .await
        .expect("revoke invite");
    let (receipt_resp, _) = node
        .handle_request(
            &ctx,
            RequestId(42),
            SomadRequest::GetInviteReceipt {
                target_host_id: Some(HostId::from_uuid(node.config.host.id)),
                invite_token: None,
                invite_id,
                original_command_id: accept_cmd,
            },
        )
        .await
        .expect("get invite receipt revoked");
    match receipt_resp {
        SomadResponse::InviteAccepted {
            enrollment_id: rid,
            receipt_status,
            status,
            current_authorized_grants,
            ..
        } => {
            assert_eq!(rid, enrollment_id);
            assert_eq!(receipt_status, InviteReceiptStatus::Committed);
            assert_eq!(status, InviteEnrollmentStatus::Revoked);
            assert_eq!(
                current_authorized_grants,
                Vec::<AuthorizedGrantSummary>::new()
            );
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // 5. Uncommitted expired invite fails with ApprovalExpired.
    let (exp_resp, _) = node
        .handle_request(
            &ctx,
            RequestId(5),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.11:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: grants,
                default_space_hint: None,
                expires_at: Some(format_unix_secs(now_unix_secs() - 10)),
                bound_invitee: None,
            },
        )
        .await
        .expect("create expired invite");
    let exp_token = match exp_resp {
        SomadResponse::InviteCreated { invite_token, .. } => invite_token,
        other => panic!("unexpected: {other:?}"),
    };
    let err = node
        .handle_request(
            &ctx,
            RequestId(6),
            SomadRequest::AcceptInvite {
                command_id: CommandId::new_v4(),
                invite_token: exp_token,
                target_profile_id: None,
            },
        )
        .await
        .expect_err("expired invite must fail");
    assert_eq!(err.code, ErrorCode::ApprovalExpired);

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn catalog_pre_filters_private_and_internal_bots_and_reports_engram_health() {
    let tmp = std::env::temp_dir().join(format!("soma-catalog-test-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();

    let (resp, _) = node
        .handle_request(
            &ctx,
            RequestId(7),
            SomadRequest::GetCatalog {
                profile_id: None,
                workspaces_by_host: BTreeMap::new(),
                include_offline: true,
            },
        )
        .await
        .expect("get catalog");

    match resp {
        SomadResponse::Catalog { hosts, bots, .. } => {
            assert_eq!(hosts.len(), 1);
            assert_eq!(hosts[0].engram_status, EngramHealthStatus::Disabled);
            let addrs: Vec<&str> = bots.iter().map(|b| b.address.as_str()).collect();
            assert!(
                addrs.contains(&"hearth@home-nas"),
                "public bot must be listed"
            );
            assert!(
                !addrs.contains(&"secret-helper@home-nas"),
                "private bot must be omitted from listing"
            );
            assert!(
                !addrs.contains(&"internal-worker@home-nas"),
                "internal bot must be omitted from listing"
            );
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // Exact resolve: private succeeds with tier clamped to ceiling (`Act`, never `Approve`).
    let (resolved, _) = node
        .handle_request(
            &ctx,
            RequestId(8),
            SomadRequest::ResolveCatalogEntry {
                query: "secret-helper@home-nas".to_owned(),
                profile_id: None,
            },
        )
        .await
        .expect("private bot exact resolve succeeds");
    match resolved {
        SomadResponse::CatalogEntry { bot, .. } => {
            assert_eq!(bot.address.as_str(), "secret-helper@home-nas");
            assert_eq!(bot.effective_tier, EffectiveBotTierWire::Act);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Wrong host suffix must return NotFound (never fall back to local host).
    let wrong_host_err = node
        .handle_request(
            &ctx,
            RequestId(81),
            SomadRequest::ResolveCatalogEntry {
                query: "secret-helper@other-host".to_owned(),
                profile_id: None,
            },
        )
        .await
        .expect_err("wrong host suffix must return NotFound");
    assert_eq!(wrong_host_err.code, ErrorCode::NotFound);

    // Unused imports guard for future extensions.
    let err = node
        .handle_request(
            &ctx,
            RequestId(9),
            SomadRequest::ResolveCatalogEntry {
                query: "internal-worker@home-nas".to_owned(),
                profile_id: None,
            },
        )
        .await
        .expect_err("internal bot must return NotFound even on exact resolve");
    assert_eq!(err.code, ErrorCode::NotFound);

    // Unused imports guard for future extensions.
    let _ = (BotId::new_v4(), std::mem::size_of::<AuthContext>());
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn concurrent_invite_redemption_has_strictly_one_winner() {
    let tmp = std::env::temp_dir().join(format!("soma-invite-race-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let grants = AuthorizedGrantSummary {
        target_bots: vec!["hearth".to_owned()],
        allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
        max_tier: EffectiveBotTierWire::Chat,
        max_hops: 1,
        vault_ceiling: BTreeMap::new(),
        expires_at: None,
    };
    let (resp, _) = node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.20:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: grants,
                default_space_hint: None,
                expires_at: Some(format_unix_secs(now_unix_secs() + 600)),
                bound_invitee: None,
            },
        )
        .await
        .expect("create invite");
    let token = match resp {
        SomadResponse::InviteCreated { invite_token, .. } => invite_token,
        other => panic!("unexpected: {other:?}"),
    };
    let n1 = Arc::clone(&node);
    let n2 = Arc::clone(&node);
    let c1 = ctx.clone();
    let c2 = ctx.clone();
    let t1 = token.clone();
    let t2 = token;
    let (r1, r2) = tokio::join!(
        n1.handle_request(
            &c1,
            RequestId(2),
            SomadRequest::AcceptInvite {
                command_id: CommandId::new_v4(),
                invite_token: t1,
                target_profile_id: None,
            },
        ),
        n2.handle_request(
            &c2,
            RequestId(3),
            SomadRequest::AcceptInvite {
                command_id: CommandId::new_v4(),
                invite_token: t2,
                target_profile_id: None,
            },
        ),
    );
    let winners = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    assert_eq!(winners, 1, "strictly one concurrent redemption may commit");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sandbox_engram_toml_stays_inside_explicit_state_dir() {
    let tmp = std::path::Path::new("/tmp/soma-sandbox-check");
    let cfg = parse_config(&default_personal_config_toml(tmp, "sandbox")).unwrap();
    let toml_out = somad::engram_bridge::generate_managed_engram_toml_for_config_with_state_dir(
        &cfg,
        &"a".repeat(64),
        &tmp.join("run/engramd.sock"),
        Some(tmp),
    );
    assert!(toml_out.contains("state_dir = \"/tmp/soma-sandbox-check/engram\""));
    assert!(toml_out.contains("data_dir = \"/tmp/soma-sandbox-check/engram\""));
    assert!(toml_out.contains("cache_dir = \"/tmp/soma-sandbox-check/engram/cache\""));

    let owner = load_or_create_owner(
        &std::env::temp_dir().join(format!("soma-owner-grants-{}", Uuid::now_v7())),
    )
    .unwrap();
    let expanded = somad::config::validate_and_expand(&cfg, Some(&owner)).unwrap();
    let owner_vaults: BTreeSet<String> = expanded
        .grants
        .vault
        .iter()
        .flat_map(|g| g.vaults.iter().cloned())
        .collect();
    assert!(owner_vaults.contains("vault:owner-mind"));
    assert!(owner_vaults.contains("vault:ws-default"));
    assert!(owner_vaults.contains("vault:notes"));
}

#[tokio::test]
async fn invite_retry_with_different_invite_returns_command_id_taken() {
    let tmp = std::env::temp_dir().join(format!("soma-invite-digest-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let grants_chat = AuthorizedGrantSummary {
        target_bots: vec!["hearth".to_owned()],
        allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
        max_tier: EffectiveBotTierWire::Chat,
        max_hops: 1,
        vault_ceiling: BTreeMap::new(),
        expires_at: None,
    };
    let grants_obs = AuthorizedGrantSummary {
        max_tier: EffectiveBotTierWire::Observe,
        ..grants_chat.clone()
    };
    let (ra, _) = node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.30:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: grants_chat,
                default_space_hint: None,
                expires_at: Some(format_unix_secs(now_unix_secs() + 600)),
                bound_invitee: None,
            },
        )
        .await
        .expect("create invite A");
    let token_a = match ra {
        SomadResponse::InviteCreated { invite_token, .. } => invite_token,
        other => panic!("unexpected: {other:?}"),
    };
    let (rb, _) = node
        .handle_request(
            &ctx,
            RequestId(2),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.31:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: grants_obs,
                default_space_hint: None,
                expires_at: Some(format_unix_secs(now_unix_secs() + 600)),
                bound_invitee: None,
            },
        )
        .await
        .expect("create invite B");
    let token_b = match rb {
        SomadResponse::InviteCreated { invite_token, .. } => invite_token,
        other => panic!("unexpected: {other:?}"),
    };

    let cmd = CommandId::new_v4();
    node.handle_request(
        &ctx,
        RequestId(3),
        SomadRequest::AcceptInvite {
            command_id: cmd,
            invite_token: token_a,
            target_profile_id: None,
        },
    )
    .await
    .expect("accept A succeeds");

    let err = node
        .handle_request(
            &ctx,
            RequestId(4),
            SomadRequest::AcceptInvite {
                command_id: cmd,
                invite_token: token_b,
                target_profile_id: None,
            },
        )
        .await
        .expect_err("reusing A command_id with B must fail");
    assert_eq!(err.code, ErrorCode::CommandIdTaken);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn default_workspace_id_matches_managed_engram_ws_default() {
    let tmp = std::env::temp_dir().join(format!("soma-wsid-match-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let cfg = parse_config(&default_personal_config_toml(&tmp, "ws-test")).unwrap();
    let mut store = somad::store::EventStore::open(&tmp).unwrap();
    store.bootstrap_from_config(&cfg).unwrap();
    let ws_id = *store.state().workspaces.keys().next().expect("default ws");
    let eng_toml = somad::engram_bridge::generate_managed_engram_toml_for_config(
        &cfg,
        &"a".repeat(64),
        &tmp.join("run/engramd.sock"),
    );
    assert!(
        eng_toml.contains(&format!("workspace_id = \"{ws_id}\"")),
        "ws-default workspace_id must match EventStore default workspace_id {ws_id}:\n{eng_toml}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn create_invite_deduplicates_command_id_and_rejects_mismatch() {
    let tmp = std::env::temp_dir().join(format!("soma-create-dedup-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let cmd = CommandId::new_v4();
    let grants_chat = AuthorizedGrantSummary {
        target_bots: vec!["hearth".to_owned()],
        allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
        max_tier: EffectiveBotTierWire::Chat,
        max_hops: 1,
        vault_ceiling: BTreeMap::new(),
        expires_at: None,
    };
    let (r1, _) = node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateInvite {
                command_id: cmd,
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: grants_chat.clone(),
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("first CreateInvite");
    let id1 = match r1 {
        SomadResponse::InviteCreated { invite_id, .. } => invite_id,
        other => panic!("unexpected: {other:?}"),
    };
    let (r2, _) = node
        .handle_request(
            &ctx,
            RequestId(2),
            SomadRequest::CreateInvite {
                command_id: cmd,
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: grants_chat.clone(),
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("idempotent CreateInvite retry");
    let id2 = match r2 {
        SomadResponse::InviteCreated {
            invite_id,
            invite_token,
            ..
        } => {
            assert!(
                invite_token.is_empty(),
                "cached WAL response must redact plaintext spt_ token"
            );
            invite_id
        }
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(id1, id2);

    let grants_obs = AuthorizedGrantSummary {
        max_tier: EffectiveBotTierWire::Observe,
        ..grants_chat
    };
    let err = node
        .handle_request(
            &ctx,
            RequestId(3),
            SomadRequest::CreateInvite {
                command_id: cmd,
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: grants_obs,
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect_err("changed params with same CommandId must fail");
    assert_eq!(err.code, ErrorCode::CommandIdTaken);
    let _ = fs::remove_dir_all(&tmp);
}

async fn create_invite_helper(node: &Arc<SomadNode>, ctx: &ConnectionContext, req_id: u64) -> Uuid {
    let (r, _) = node
        .handle_request(
            ctx,
            RequestId(req_id),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: AuthorizedGrantSummary {
                    target_bots: vec!["hearth".to_owned()],
                    allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
                    max_tier: EffectiveBotTierWire::Chat,
                    max_hops: 1,
                    vault_ceiling: BTreeMap::new(),
                    expires_at: None,
                },
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("CreateInvite");
    match r {
        SomadResponse::InviteCreated { invite_id, .. } => invite_id,
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn revoke_invite_replay_never_rolls_back_policy_generation() {
    let tmp = std::env::temp_dir().join(format!("soma-revoke-replay-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let id_a = create_invite_helper(&node, &ctx, 1).await;
    let id_b = create_invite_helper(&node, &ctx, 2).await;
    let cmd_a = CommandId::new_v4();
    let cmd_b = CommandId::new_v4();

    let (ra, _) = node
        .handle_request(
            &ctx,
            RequestId(3),
            SomadRequest::RevokeInvite {
                command_id: cmd_a,
                invite_id: id_a,
            },
        )
        .await
        .expect("revoke A");
    let gen_a = match ra {
        SomadResponse::InviteRevoked {
            policy_generation, ..
        } => policy_generation,
        other => panic!("unexpected: {other:?}"),
    };

    let (rb, _) = node
        .handle_request(
            &ctx,
            RequestId(4),
            SomadRequest::RevokeInvite {
                command_id: cmd_b,
                invite_id: id_b,
            },
        )
        .await
        .expect("revoke B");
    let gen_b = match rb {
        SomadResponse::InviteRevoked {
            policy_generation, ..
        } => policy_generation,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(gen_b > gen_a, "expected {gen_b} > {gen_a}");

    // Replay revoke A with cmd_a: returns cached gen_a without rolling back live policy.
    let (ra_replay, _) = node
        .handle_request(
            &ctx,
            RequestId(5),
            SomadRequest::RevokeInvite {
                command_id: cmd_a,
                invite_id: id_a,
            },
        )
        .await
        .expect("replay revoke A");
    let gen_a_replay = match ra_replay {
        SomadResponse::InviteRevoked {
            policy_generation, ..
        } => policy_generation,
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(gen_a_replay, gen_a);

    let (cat, _) = node
        .handle_request(
            &ctx,
            RequestId(6),
            SomadRequest::GetCatalog {
                profile_id: None,
                workspaces_by_host: BTreeMap::new(),
                include_offline: true,
            },
        )
        .await
        .expect("GetCatalog");
    match cat {
        SomadResponse::Catalog { hosts, .. } => assert_eq!(
            hosts[0].policy_generation, gen_b,
            "replaying completed revoke must not roll back live policy_generation"
        ),
        other => panic!("unexpected: {other:?}"),
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn revoke_invite_disabled_engram_emits_visibility_revoked_once() {
    let tmp = std::env::temp_dir().join(format!("soma-revoke-resync-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let mut rx = node.resync_tx.subscribe();
    let (r, _) = node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: AuthorizedGrantSummary {
                    target_bots: vec!["hearth".to_owned()],
                    allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
                    max_tier: EffectiveBotTierWire::Chat,
                    max_hops: 1,
                    vault_ceiling: BTreeMap::new(),
                    expires_at: None,
                },
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("CreateInvite");
    let invite_id = match r {
        SomadResponse::InviteCreated { invite_id, .. } => invite_id,
        other => panic!("unexpected: {other:?}"),
    };
    let cmd = CommandId::new_v4();
    node.handle_request(
        &ctx,
        RequestId(2),
        SomadRequest::RevokeInvite {
            command_id: cmd,
            invite_id,
        },
    )
    .await
    .expect("RevokeInvite");
    let (ev_id, reason) = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
        .await
        .expect("VisibilityRevoked must be emitted when engram is disabled")
        .expect("recv");
    assert_eq!(ev_id, invite_id);
    assert_eq!(reason, synapse::replay::ResyncReason::VisibilityRevoked);

    // Replay must not emit a duplicate resync frame.
    node.handle_request(
        &ctx,
        RequestId(3),
        SomadRequest::RevokeInvite {
            command_id: cmd,
            invite_id,
        },
    )
    .await
    .expect("RevokeInvite replay");
    assert!(
        rx.try_recv().is_err(),
        "replaying completed RevokeInvite must not emit a second VisibilityRevoked"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn concurrent_revoke_and_move_share_command_id_single_winner() {
    let tmp = std::env::temp_dir().join(format!("soma-race-cmd-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let bot_id = BotId::from_uuid(
        node.policy
            .read()
            .await
            .bots_by_slug
            .get("hearth")
            .expect("hearth")
            .id,
    );
    for i in 0..20u64 {
        let (r, _) = node
            .handle_request(
                &ctx,
                RequestId(100 + i),
                SomadRequest::CreateInvite {
                    command_id: CommandId::new_v4(),
                    alias_hint: None,
                    endpoint: "100.64.0.40:7444".to_owned(),
                    preapproved_circles: vec![],
                    preapproved_grants: AuthorizedGrantSummary {
                        target_bots: vec!["hearth".to_owned()],
                        allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
                        max_tier: EffectiveBotTierWire::Chat,
                        max_hops: 1,
                        vault_ceiling: BTreeMap::new(),
                        expires_at: None,
                    },
                    default_space_hint: None,
                    expires_at: None,
                    bound_invitee: None,
                },
            )
            .await
            .expect("CreateInvite");
        let invite_id = match r {
            SomadResponse::InviteCreated { invite_id, .. } => invite_id,
            other => panic!("unexpected: {other:?}"),
        };
        let shared_cmd = CommandId::new_v4();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let n1 = Arc::clone(&node);
        let c1 = ctx.clone();
        let b1 = Arc::clone(&barrier);
        let revoke_task = tokio::spawn(async move {
            b1.wait().await;
            n1.handle_request(
                &c1,
                RequestId(1000 + i),
                SomadRequest::RevokeInvite {
                    command_id: shared_cmd,
                    invite_id,
                },
            )
            .await
        });
        let n2 = Arc::clone(&node);
        let c2 = ctx.clone();
        let b2 = Arc::clone(&barrier);
        let move_task = tokio::spawn(async move {
            b2.wait().await;
            n2.handle_request(
                &c2,
                RequestId(2000 + i),
                SomadRequest::MoveSquadMember {
                    command_id: shared_cmd,
                    bot_id,
                    from_squad_id: None,
                    to_squad_id: None,
                },
            )
            .await
        });
        let (r1, r2) = tokio::join!(revoke_task, move_task);
        let r1 = r1.expect("revoke join");
        let r2 = r2.expect("move join");
        assert!(
            r1.is_ok() ^ r2.is_ok(),
            "iter {i}: expected strictly one winner for shared command_id, got revoke={r1:?} move={r2:?}"
        );
        let err = r1.err().or_else(|| r2.err()).expect("one error");
        assert_eq!(err.code, ErrorCode::CommandIdTaken);
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn create_issue_cannot_steal_invite_command_id() {
    let tmp = std::env::temp_dir().join(format!("soma-issue-cmd-conflict-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let project_id = *node
        .store
        .read()
        .await
        .state()
        .projects
        .keys()
        .next()
        .expect("default project");
    let shared_cmd = CommandId::new_v4();
    let grants = AuthorizedGrantSummary {
        target_bots: vec!["hearth".to_owned()],
        allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
        max_tier: EffectiveBotTierWire::Chat,
        max_hops: 1,
        vault_ceiling: BTreeMap::new(),
        expires_at: None,
    };
    let (r1, _) = node
        .handle_request(
            &ctx,
            RequestId(2),
            SomadRequest::CreateInvite {
                command_id: shared_cmd,
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: grants.clone(),
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("CreateInvite");
    let invite_id = match r1 {
        SomadResponse::InviteCreated { invite_id, .. } => invite_id,
        other => panic!("unexpected: {other:?}"),
    };

    let err = node
        .handle_request(
            &ctx,
            RequestId(3),
            SomadRequest::CreateIssue {
                command_id: shared_cmd,
                project_id,
                title: "should fail".to_owned(),
                description: String::new(),
                priority: synapse::somad::IssuePriority::Medium,
                parent_id: None,
                stage: None,
                labels: Vec::new(),
                human_assignees: Vec::new(),
                bot_assignee: None,
            },
        )
        .await
        .expect_err("CreateIssue must not steal invite command_id");
    assert_eq!(err.code, ErrorCode::CommandIdTaken);

    let (retry, _) = node
        .handle_request(
            &ctx,
            RequestId(4),
            SomadRequest::CreateInvite {
                command_id: shared_cmd,
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: grants,
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("CreateInvite retry must still succeed");
    match retry {
        SomadResponse::InviteCreated {
            invite_id: retry_id,
            ..
        } => assert_eq!(retry_id, invite_id),
        other => panic!("unexpected: {other:?}"),
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn concurrent_set_bot_harness_config_and_create_invite_single_winner() {
    let tmp = std::env::temp_dir().join(format!("soma-cfg-invite-race-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let bot_id = BotId::from_uuid(
        node.policy
            .read()
            .await
            .bots_by_slug
            .get("hearth")
            .expect("hearth")
            .id,
    );
    let grants = AuthorizedGrantSummary {
        target_bots: vec!["hearth".to_owned()],
        allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
        max_tier: EffectiveBotTierWire::Chat,
        max_hops: 1,
        vault_ceiling: BTreeMap::new(),
        expires_at: None,
    };
    for i in 0..20u64 {
        let gen_before = node.policy.read().await.policy_generation;
        let marker = format!("--race-{i}");
        let shared_cmd = CommandId::new_v4();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));

        let n1 = Arc::clone(&node);
        let c1 = ctx.clone();
        let b1 = Arc::clone(&barrier);
        let m1 = marker.clone();
        let cfg_task = tokio::spawn(async move {
            b1.wait().await;
            n1.handle_request(
                &c1,
                RequestId(1000 + i),
                SomadRequest::SetBotHarnessConfig {
                    command_id: shared_cmd,
                    bot_id,
                    scope: synapse::somad::BotHarnessScope::MainChat,
                    profile_id: None,
                    clear_override: false,
                    expected_policy_generation: None,
                    profile: None,
                    clear_profile: false,
                    harness: None,
                    clear_harness: false,
                    provider: Some(synapse::somad::BotProviderOverride {
                        command: None,
                        args: Some(vec![m1]),
                        env: BTreeMap::new(),
                        model: None,
                        clear_model: false,
                    }),
                },
            )
            .await
        });

        let n2 = Arc::clone(&node);
        let c2 = ctx.clone();
        let b2 = Arc::clone(&barrier);
        let g2 = grants.clone();
        let inv_task = tokio::spawn(async move {
            b2.wait().await;
            n2.handle_request(
                &c2,
                RequestId(2000 + i),
                SomadRequest::CreateInvite {
                    command_id: shared_cmd,
                    alias_hint: None,
                    endpoint: "100.64.0.40:7444".to_owned(),
                    preapproved_circles: vec![],
                    preapproved_grants: g2,
                    default_space_hint: None,
                    expires_at: None,
                    bound_invitee: None,
                },
            )
            .await
        });

        let (r_cfg, r_inv) = tokio::join!(cfg_task, inv_task);
        let r_cfg = r_cfg.expect("cfg join");
        let r_inv = r_inv.expect("inv join");
        assert!(
            r_cfg.is_ok() ^ r_inv.is_ok(),
            "iter {i}: expected strictly one winner, got cfg={r_cfg:?} inv={r_inv:?}"
        );
        let err = r_cfg.as_ref().err().or(r_inv.as_ref().err()).unwrap();
        assert_eq!(err.code, ErrorCode::CommandIdTaken);

        let gen_after = node.policy.read().await.policy_generation;
        let cfg_args = node
            .live_config
            .read()
            .await
            .bots
            .get("hearth")
            .and_then(|b| b.provider.as_ref())
            .and_then(|p| p.args.clone())
            .unwrap_or_default();
        if r_inv.is_ok() {
            assert_eq!(
                gen_after, gen_before,
                "iter {i}: rejected SetBotHarnessConfig must not bump policy_generation"
            );
            assert!(
                !cfg_args.contains(&marker),
                "iter {i}: rejected SetBotHarnessConfig must not mutate live_config"
            );
        } else {
            assert_eq!(
                gen_after,
                gen_before + 1,
                "iter {i}: winning SetBotHarnessConfig must bump policy_generation by 1"
            );
            assert!(cfg_args.contains(&marker));
        }
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn accept_invite_retry_rejects_changed_target_profile() {
    let tmp = std::env::temp_dir().join(format!("soma-accept-profile-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let (created, _) = node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: AuthorizedGrantSummary {
                    target_bots: vec!["hearth".to_owned()],
                    allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
                    max_tier: EffectiveBotTierWire::Chat,
                    max_hops: 1,
                    vault_ceiling: BTreeMap::new(),
                    expires_at: None,
                },
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("CreateInvite");
    let token = match created {
        SomadResponse::InviteCreated { invite_token, .. } => invite_token,
        other => panic!("unexpected: {other:?}"),
    };
    let cmd = CommandId::new_v4();
    let profile_p = Uuid::now_v7();
    let profile_q = Uuid::now_v7();

    let (r1, _) = node
        .handle_request(
            &ctx,
            RequestId(2),
            SomadRequest::AcceptInvite {
                command_id: cmd,
                invite_token: token.clone(),
                target_profile_id: Some(profile_p),
            },
        )
        .await
        .expect("AcceptInvite with profile P");
    let enrollment_id = match r1 {
        SomadResponse::InviteAccepted { enrollment_id, .. } => enrollment_id,
        other => panic!("unexpected: {other:?}"),
    };

    for (req_id, prof) in [(3, Some(profile_q)), (4, None)] {
        let err = node
            .handle_request(
                &ctx,
                RequestId(req_id),
                SomadRequest::AcceptInvite {
                    command_id: cmd,
                    invite_token: token.clone(),
                    target_profile_id: prof,
                },
            )
            .await
            .expect_err("changed target_profile_id must return CommandIdTaken");
        assert_eq!(err.code, ErrorCode::CommandIdTaken);
    }

    let (retry, _) = node
        .handle_request(
            &ctx,
            RequestId(5),
            SomadRequest::AcceptInvite {
                command_id: cmd,
                invite_token: token,
                target_profile_id: Some(profile_p),
            },
        )
        .await
        .expect("matching retry must succeed");
    match retry {
        SomadResponse::InviteAccepted {
            enrollment_id: retry_id,
            ..
        } => assert_eq!(retry_id, enrollment_id),
        other => panic!("unexpected: {other:?}"),
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[tokio::test]
async fn commit_redemption_rolls_back_on_persist_failure() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = std::env::temp_dir().join(format!("soma-commit-rollback-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let (created, _) = node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: AuthorizedGrantSummary {
                    target_bots: vec!["hearth".to_owned()],
                    allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
                    max_tier: EffectiveBotTierWire::Chat,
                    max_hops: 1,
                    vault_ceiling: BTreeMap::new(),
                    expires_at: None,
                },
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("CreateInvite");
    let (invite_id, token) = match created {
        SomadResponse::InviteCreated {
            invite_id,
            invite_token,
            ..
        } => (invite_id, invite_token),
        other => panic!("unexpected: {other:?}"),
    };

    let orig_mode = fs::metadata(&tmp).unwrap().permissions().mode();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o500)).unwrap();

    let cmd = CommandId::new_v4();
    let err = node
        .handle_request(
            &ctx,
            RequestId(2),
            SomadRequest::AcceptInvite {
                command_id: cmd,
                invite_token: token.clone(),
                target_profile_id: None,
            },
        )
        .await;
    // Skip assertion if running as root (chmod 0500 does not block root writes).
    if err.is_err() {
        let receipt_err = node
            .handle_request(
                &ctx,
                RequestId(3),
                SomadRequest::GetInviteReceipt {
                    target_host_id: None,
                    invite_token: Some(token),
                    invite_id,
                    original_command_id: cmd,
                },
            )
            .await
            .expect_err("failed write must not leave an in-memory receipt");
        assert_eq!(receipt_err.code, ErrorCode::NotFound);
        let invites = node.invites.lock().await;
        assert!(
            !invites.get(invite_id).unwrap().consumed,
            "failed write must roll back consumed=false"
        );
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(orig_mode)).unwrap();
    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn accept_invite_completes_pending_epoch_bump_exactly_once() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = std::env::temp_dir().join(format!("soma-epoch-recover-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let gen_before = node.policy.read().await.policy_generation;

    let (created, _) = node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: AuthorizedGrantSummary {
                    target_bots: vec!["hearth".to_owned()],
                    allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
                    max_tier: EffectiveBotTierWire::Chat,
                    max_hops: 1,
                    vault_ceiling: BTreeMap::new(),
                    expires_at: None,
                },
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("CreateInvite");
    let (invite_id, token) = match created {
        SomadResponse::InviteCreated {
            invite_id,
            invite_token,
            ..
        } => (invite_id, invite_token),
        other => panic!("unexpected: {other:?}"),
    };

    let epoch_lock = tmp.join("policy_epoch.lock");
    let orig_mode = fs::metadata(&epoch_lock).unwrap().permissions().mode();
    fs::set_permissions(&epoch_lock, fs::Permissions::from_mode(0o400)).unwrap();

    let cmd = CommandId::new_v4();
    let res = node
        .handle_request(
            &ctx,
            RequestId(2),
            SomadRequest::AcceptInvite {
                command_id: cmd,
                invite_token: token.clone(),
                target_profile_id: None,
            },
        )
        .await;
    fs::set_permissions(&epoch_lock, fs::Permissions::from_mode(orig_mode)).unwrap();

    // Only assert recovery path when non-root FS permissions blocked the bump.
    if res.is_err() {
        assert_eq!(
            node.policy.read().await.policy_generation,
            gen_before,
            "failed bump must leave policy_generation unchanged"
        );
        let (rec1, _) = node
            .handle_request(
                &ctx,
                RequestId(3),
                SomadRequest::GetInviteReceipt {
                    target_host_id: None,
                    invite_token: Some(token.clone()),
                    invite_id,
                    original_command_id: cmd,
                },
            )
            .await
            .expect("GetInviteReceipt recovery must complete pending bump");
        let gen_after_1 = match rec1 {
            SomadResponse::InviteAccepted {
                current_policy_generation,
                ..
            } => current_policy_generation,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(gen_after_1, gen_before + 1);
        assert_eq!(node.policy.read().await.policy_generation, gen_before + 1);

        let (rec2, _) = node
            .handle_request(
                &ctx,
                RequestId(4),
                SomadRequest::GetInviteReceipt {
                    target_host_id: None,
                    invite_token: Some(token),
                    invite_id,
                    original_command_id: cmd,
                },
            )
            .await
            .expect("second GetInviteReceipt must be idempotent");
        let gen_after_2 = match rec2 {
            SomadResponse::InviteAccepted {
                current_policy_generation,
                ..
            } => current_policy_generation,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(
            gen_after_2, gen_after_1,
            "recovery must bump policy_generation exactly once"
        );
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn commit_redemption_after_rename_sync_failure_preserves_receipt() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = std::env::temp_dir().join(format!("soma-sync-fail-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let (created, _) = node
        .handle_request(
            &ctx,
            RequestId(1),
            SomadRequest::CreateInvite {
                command_id: CommandId::new_v4(),
                alias_hint: None,
                endpoint: "100.64.0.40:7444".to_owned(),
                preapproved_circles: vec![],
                preapproved_grants: AuthorizedGrantSummary {
                    target_bots: vec!["hearth".to_owned()],
                    allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
                    max_tier: EffectiveBotTierWire::Chat,
                    max_hops: 1,
                    vault_ceiling: BTreeMap::new(),
                    expires_at: None,
                },
                default_space_hint: None,
                expires_at: None,
                bound_invitee: None,
            },
        )
        .await
        .expect("CreateInvite");
    let (invite_id, token) = match created {
        SomadResponse::InviteCreated {
            invite_id,
            invite_token,
            ..
        } => (invite_id, invite_token),
        other => panic!("unexpected: {other:?}"),
    };

    // 0300 allows tmp create + rename(2) but denies File::open(dir) in sync_dir.
    let orig_mode = fs::metadata(&tmp).unwrap().permissions().mode();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o300)).unwrap();

    let cmd1 = CommandId::new_v4();
    let first = node
        .handle_request(
            &ctx,
            RequestId(2),
            SomadRequest::AcceptInvite {
                command_id: cmd1,
                invite_token: token.clone(),
                target_profile_id: None,
            },
        )
        .await;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(orig_mode)).unwrap();

    if first.is_err() {
        let second_err = node
            .handle_request(
                &ctx,
                RequestId(3),
                SomadRequest::AcceptInvite {
                    command_id: CommandId::new_v4(),
                    invite_token: token.clone(),
                    target_profile_id: None,
                },
            )
            .await
            .expect_err("second command must not replace committed receipt after sync failure");
        assert_eq!(second_err.code, ErrorCode::Forbidden);

        let (rec, _) = node
            .handle_request(
                &ctx,
                RequestId(4),
                SomadRequest::GetInviteReceipt {
                    target_host_id: None,
                    invite_token: Some(token),
                    invite_id,
                    original_command_id: cmd1,
                },
            )
            .await
            .expect("original receipt must remain visible in memory");
        assert!(matches!(rec, SomadResponse::InviteAccepted { .. }));
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn policy_epoch_bump_for_activation_is_idempotent() {
    let tmp = std::env::temp_dir().join(format!("soma-epoch-idem-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let mut store = somad::authz::PolicyEpochStore::open_and_bump(&tmp).unwrap();
    let base = store.generation();
    let act_id = Uuid::now_v7();
    let g1 = store.bump_for_activation(act_id).unwrap();
    let g2 = store.bump_for_activation(act_id).unwrap();
    assert_eq!(g1, base + 1);
    assert_eq!(g2, g1, "repeated activation bump must return recorded gen");
    assert_eq!(store.generation(), g1);
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn concurrent_invite_reply_never_reports_active_at_revoked_generation() {
    let tmp = std::env::temp_dir().join(format!("soma-inv-rev-race-{}", Uuid::now_v7()));
    fs::create_dir_all(&tmp).unwrap();
    let node = test_node(&tmp);
    let mut ctx = owner_ctx(&node);
    ctx.delegators.clear();
    let host_id = HostId::from_uuid(node.config.host.id);
    let invite_id = create_invite_helper(&node, &ctx, 1).await;
    let token = {
        let (created, _) = node
            .handle_request(
                &ctx,
                RequestId(2),
                SomadRequest::CreateInvite {
                    command_id: CommandId::new_v4(),
                    alias_hint: None,
                    endpoint: "100.64.0.40:7444".to_owned(),
                    preapproved_circles: vec![],
                    preapproved_grants: AuthorizedGrantSummary {
                        target_bots: vec!["hearth".to_owned()],
                        allowed_actions: ["message"].into_iter().map(str::to_owned).collect(),
                        max_tier: EffectiveBotTierWire::Chat,
                        max_hops: 1,
                        vault_ceiling: BTreeMap::new(),
                        expires_at: None,
                    },
                    default_space_hint: None,
                    expires_at: None,
                    bound_invitee: None,
                },
            )
            .await
            .expect("CreateInvite");
        match created {
            SomadResponse::InviteCreated {
                invite_id: _,
                invite_token,
                ..
            } => invite_token,
            other => panic!("unexpected: {other:?}"),
        }
    };
    let _ = invite_id;
    let raw = somad::fs_util::hex_decode(&token).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let target_invite_id = Uuid::parse_str(parsed["invite_id"].as_str().unwrap()).unwrap();
    let accept_cmd = CommandId::new_v4();

    // Hold policy_reload_lock so initial AcceptInvite commits its receipt, then replay and
    // GetInviteReceipt both capture the pre-revocation record and wait on policy_reload_lock.
    let reload_guard = node.policy_reload_lock.lock().await;
    let spawn_accept = |req_id: u64| {
        let n = Arc::clone(&node);
        let c = ctx.clone();
        let tok = token.clone();
        tokio::spawn(async move {
            n.handle_request(
                &c,
                RequestId(req_id),
                SomadRequest::AcceptInvite {
                    command_id: accept_cmd,
                    invite_token: tok,
                    target_profile_id: None,
                },
            )
            .await
        })
    };
    let accept_initial = spawn_accept(10);
    while node
        .invites
        .lock()
        .await
        .get_receipt(host_id, accept_cmd)
        .is_none()
    {
        tokio::task::yield_now().await;
    }
    let accept_replay = spawn_accept(11);
    let receipt_task = {
        let n = Arc::clone(&node);
        let c = ctx.clone();
        let tok = token.clone();
        tokio::spawn(async move {
            n.handle_request(
                &c,
                RequestId(12),
                SomadRequest::GetInviteReceipt {
                    target_host_id: None,
                    invite_token: Some(tok),
                    invite_id: target_invite_id,
                    original_command_id: accept_cmd,
                },
            )
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Revoke the invite and advance live policy while all three callers are parked before
    // finish_invite_activation's final snapshot.
    let revoke_gen = node.epoch_store.lock().await.bump().unwrap();
    node.invites
        .lock()
        .await
        .revoke_with_command(
            ctx.principal_uuid,
            CommandId::new_v4(),
            somad::fs_util::sha256_hex(format!("revoke_invite:{target_invite_id}").as_bytes()),
            target_invite_id,
            revoke_gen,
            false,
        )
        .unwrap();
    let live_cfg = node.live_config.read().await.clone();
    let recompiled =
        somad::authz::CompiledPolicy::compile(&live_cfg, node.owner.as_ref(), revoke_gen).unwrap();
    *node.policy.write().await = Arc::new(recompiled);
    drop(reload_guard);

    let (r_initial, r_replay, r_receipt) =
        tokio::join!(accept_initial, accept_replay, receipt_task);
    for (label, res) in [
        ("initial AcceptInvite", r_initial.unwrap()),
        ("replay AcceptInvite", r_replay.unwrap()),
        ("GetInviteReceipt", r_receipt.unwrap()),
    ] {
        let (resp, _) = res.unwrap_or_else(|e| panic!("{label} must succeed: {e:?}"));
        match resp {
            SomadResponse::InviteAccepted {
                current_policy_generation,
                status,
                current_authorized_grants,
                ..
            } => {
                assert!(
                    current_policy_generation >= revoke_gen,
                    "{label}: expected gen >= {revoke_gen}, got {current_policy_generation}"
                );
                assert_eq!(
                    status,
                    InviteEnrollmentStatus::Revoked,
                    "{label}: gen {current_policy_generation} >= revoke {revoke_gen} must be Revoked"
                );
                assert!(
                    current_authorized_grants.is_empty(),
                    "{label}: gen {current_policy_generation} >= revoke {revoke_gen} must have empty grants"
                );
            }
            other => panic!("{label}: unexpected response {other:?}"),
        }
    }
    let _ = fs::remove_dir_all(&tmp);
}
