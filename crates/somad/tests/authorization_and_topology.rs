//! Conformance tests for `somad.toml` worked examples, OBO lattice proofs,
//! directional policies, internal bot isolation, hop/worker guards, approvals,
//! secret scanning, 4-rule promotion gate, and `ScopeAssertion` signing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use somad::authz::{
    AuthContext, AuthPrincipal, Classification, CompiledPolicy, HostSigningKey, IntegrityTier,
    PromotionDecision, TaintLabel, VaultWritePolicy, advance_hop_context, check_internal_bot_route,
    contains_secret_material, decide_approval, evaluate_bilateral_peer_grant,
    evaluate_effective_scope, evaluate_outbound_peer_grant, evaluate_promotion_gate,
};
use somad::config::{
    BotCapTier, OwnerRecord, PeerAction, VaultPerm, parse_config, validate_and_expand,
};
use somad::fs_util::{now_unix_secs, sha256_hex};
use synapse::error::ErrorCode;
use synapse::ids::HostId;
use synapse::somad::HandoffDirection;
use synapse::visibility::{ConnectionRole, TransportTrust};
use uuid::Uuid;

const PERSONAL_TOML: &str = r#"
schema_version = 1
mode = "personal"

[host]
id = "019412a0-0000-7000-8000-000000000001"
name = "macbook"
key_file = "keys/host.ed25519"
listen_unix = "run/somad.sock"
listen_tcp = []

[defaults]
max_hops = 4
worker_max_depth = 3
workers_per_task = 32

[engram]
socket = "run/engramd.sock"

[bots.chief]
id = "019412a0-0000-7000-8000-000000000010"
contact = "private"
tier_ceiling = "act"
vaults = { "vault:owner-mind" = ["read", "prime"], "vault:notes" = ["read", "prime"], "vault:ws-soma" = ["read", "prime", "write"] }

[bots.chief.policy]
downward = ["bot:coder"]
ask_before = ["git_push", "external_network", "promote_memory"]

[bots.coder]
id = "019412a0-0000-7000-8000-000000000011"
contact = "internal"
internal_senders = ["019412a0-0000-7000-8000-000000000010"]
tier_ceiling = "act"
vaults = { "vault:notes" = ["read"], "vault:ws-soma" = ["read", "prime", "write"] }

[bots.coder.policy]
upward = ["bot:chief"]
"#;

const FAMILY_TOML: &str = r#"
schema_version = 1
mode = "standard"

[host]
id = "019412b0-0000-7000-8000-000000000001"
name = "home-nas"
key_file = "keys/host.ed25519"
tls_cert = "keys/host.der"
tls_key = "keys/host.pk8"
listen_unix = "run/somad.sock"
listen_tcp = ["100.64.0.10:7443"]
default_device_role = "observer"

[defaults]
max_hops = 3

[principals.owen]
id = "019412b0-0000-7000-8000-000000000010"
kind = "human"

[principals.maya]
id = "019412b0-0000-7000-8000-000000000011"
kind = "human"

[principals.leo]
id = "019412b0-0000-7000-8000-000000000012"
kind = "human"

[circles.owner]
members = ["human:owen"]

[circles.parents]
members = ["human:owen", "human:maya"]

[circles.kids]
members = ["human:leo"]

[circles.family]
includes = ["circle:parents", "circle:kids"]

[[grants.bot]]
subjects = ["circle:parents"]
targets = ["bot:hearth", "bot:tutor"]
tier = "approve"

[[grants.bot]]
subjects = ["circle:kids"]
targets = ["bot:hearth"]
tier = "chat"

[[grants.bot]]
subjects = ["circle:kids"]
targets = ["bot:tutor"]
tier = "act"

[[grants.vault]]
subjects = ["circle:family"]
vaults = ["vault:family-calendar", "vault:recipes"]
perms = ["read", "prime"]

[[grants.vault]]
subjects = ["circle:parents"]
vaults = ["vault:family-calendar", "vault:recipes", "vault:parents-finance"]
perms = ["read", "prime", "write", "admin"]

[[grants.vault]]
subjects = ["circle:kids"]
vaults = ["vault:ws-homework"]
perms = ["read", "prime", "write"]

[bots.hearth]
id = "019412b0-0000-7000-8000-000000000020"
contact = "public"
tier_ceiling = "act"
vaults = { "vault:family-calendar" = ["read", "prime", "write"], "vault:recipes" = ["read", "prime"], "vault:parents-finance" = ["read", "prime"] }

[bots.hearth.policy]
approvers = ["circle:parents"]
ask_before = ["promote_memory", "calendar_external_invite"]

[bots.tutor]
id = "019412b0-0000-7000-8000-000000000021"
contact = "public"
tier_ceiling = "act"
vaults = { "vault:recipes" = ["read"], "vault:ws-homework" = ["read", "prime", "write"] }

[bots.tutor.policy]
approvers = ["circle:parents"]
ask_before = ["promote_memory"]
"#;

const ORG_TOML: &str = r#"
schema_version = 1
mode = "organization"

[host]
id = "019412c0-0000-7000-8000-000000000001"
name = "core-acme"
key_file = "/etc/soma/keys/host.ed25519"
tls_cert = "/etc/soma/keys/host.der"
tls_key = "/etc/soma/keys/host.pk8"
listen_unix = "/run/soma/somad.sock"
listen_tcp = ["10.20.0.10:7443"]
listen_peer = ["10.20.0.10:7444"]

[defaults]
max_hops = 4
require_grant_expiry_for_peers = true

[audit]
enabled = true
path = "/var/log/soma/authz-ledger.jsonl"
hash_chained = true
log_admissions = true
log_denials = true

[principals.dana]
id = "019412c0-0000-7000-8000-000000000010"
kind = "human"
oidc_issuer = "https://idp.acme.example"
oidc_sub = "user_dana_9921"

[principals.sam]
id = "019412c0-0000-7000-8000-000000000011"
kind = "human"
oidc_issuer = "https://idp.acme.example"
oidc_sub = "contractor_sam_104"

[circles.team-platform]
members = ["human:dana"]

[circles.external-contractors]
members = ["human:sam"]

[circles.squad-payments]
members = ["bot:lead", "bot:builder", "bot:reviewer"]

[circles.org-eng]
includes = ["circle:team-platform", "circle:external-contractors"]

[[grants.bot]]
subjects = ["circle:team-platform"]
targets = ["circle:squad-payments"]
tier = "approve"

[[grants.bot]]
subjects = ["circle:external-contractors"]
targets = ["bot:lead"]
tier = "act"

[[grants.vault]]
subjects = ["circle:org-eng"]
vaults = ["vault:eng-handbook"]
perms = ["read", "prime"]

[[grants.vault]]
subjects = ["circle:team-platform"]
vaults = ["vault:ws-payments", "vault:payments-project-mind"]
perms = ["read", "prime", "write", "admin"]

[[grants.vault]]
subjects = ["circle:external-contractors"]
vaults = ["vault:ws-payments"]
perms = ["read", "prime"]

[bots.lead]
id = "019412c0-0000-7000-8000-000000000020"
contact = "public"
tier_ceiling = "act"
vaults = { "vault:eng-handbook" = ["read", "prime"], "vault:ws-payments" = ["read", "prime", "write"], "vault:payments-project-mind" = ["read", "prime", "write"] }

[bots.lead.policy]
downward = ["bot:builder", "bot:reviewer"]
cross_server = ["bot:sec-scanner@sec-acme"]
approvers = ["circle:team-platform"]
ask_before = ["promote_memory", "publish_project_memory", "cross_server_handoff"]

[bots.builder]
id = "019412c0-0000-7000-8000-000000000021"
contact = "private"
tier_ceiling = "act"
vaults = { "vault:eng-handbook" = ["read", "prime"], "vault:ws-payments" = ["read", "prime", "write"] }

[bots.builder.policy]
upward = ["bot:lead"]
lateral = ["bot:reviewer"]
approvers = ["circle:team-platform"]

[bots.reviewer]
id = "019412c0-0000-7000-8000-000000000022"
contact = "internal"
internal_senders = ["019412c0-0000-7000-8000-000000000020", "019412c0-0000-7000-8000-000000000021"]
tier_ceiling = "act"
vaults = { "vault:eng-handbook" = ["read", "prime"], "vault:ws-payments" = ["read", "prime"] }

[bots.reviewer.policy]
upward = ["bot:lead"]
lateral = ["bot:builder"]

[peers.sec-acme]
host_id = "019412d0-0000-7000-8000-000000000001"
daemon_name = "sec-acme"
endpoint = "sec.acme.internal:7444"
tls_spki_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ed25519_pubkey_sha256 = "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3"
enrollment_id = "019412c0-0000-7000-8000-000000000900"
grant_revision = 3

[[peers.sec-acme.inbound_grants]]
id = "019412c0-0000-7000-8000-000000000901"
allowed_callers = [
  { kind = "human", id = "019412d0-0000-7000-8000-000000000010", address = "alex@sec-acme" },
  { kind = "bot", id = "019412d0-0000-7000-8000-000000000020", address = "sec-triage@sec-acme" },
]
target_bots = ["bot:lead"]
allowed_actions = ["hand_off", "message"]
max_tier = "act"
max_hops = 2
vault_ceiling = { "vault:eng-handbook" = ["read"] }
expires_at = 2027-03-31T00:00:00Z

[[peers.sec-acme.outbound_grants]]
id = "019412c0-0000-7000-8000-000000000902"
allowed_initiators = ["circle:team-platform"]
sending_bots = ["bot:lead"]
remote_targets = [
  { id = "019412d0-0000-7000-8000-000000000025", address = "sec-scanner@sec-acme" },
]
allowed_actions = ["hand_off", "accept_result"]
max_hops = 2
expires_at = 2027-03-31T00:00:00Z
"#;

#[test]
fn parses_all_three_worked_examples_verbatim() {
    let owner = OwnerRecord {
        owner_id: Uuid::now_v7(),
        euid: 501,
    };
    let personal = CompiledPolicy::compile(&parse_config(PERSONAL_TOML).unwrap(), Some(&owner), 1)
        .expect("personal example compiles");
    // Owner gets approve on non-internal chief, NOT on internal coder.
    let owner_p = personal.human_principal("owner").unwrap();
    assert_eq!(personal.grant_tier(&owner_p, "chief"), BotCapTier::Approve);
    assert_eq!(personal.grant_tier(&owner_p, "coder"), BotCapTier::None);

    let family = CompiledPolicy::compile(&parse_config(FAMILY_TOML).unwrap(), None, 1)
        .expect("family example compiles");
    assert_eq!(family.circles["family"].len(), 3);

    let org = CompiledPolicy::compile(&parse_config(ORG_TOML).unwrap(), None, 1)
        .expect("organization example compiles");
    assert!(org.peers_by_alias.contains_key("sec-acme"));
}

#[test]
fn rejects_invalid_configs() {
    // Unknown field
    let bad_unknown = format!("{PERSONAL_TOML}\nextra_unknown = true\n");
    assert!(parse_config(&bad_unknown).is_err());

    // Wrong schema_version
    let bad_ver = PERSONAL_TOML.replace("schema_version = 1", "schema_version = 2");
    assert!(validate_and_expand(&parse_config(&bad_ver).unwrap(), None).is_err());

    // Bot tier ceiling > act
    let bad_tier = PERSONAL_TOML.replace("tier_ceiling = \"act\"", "tier_ceiling = \"approve\"");
    assert!(validate_and_expand(&parse_config(&bad_tier).unwrap(), None).is_err());

    // Reserved slug
    let bad_slug = PERSONAL_TOML.replace("bots.chief", "bots.somad");
    assert!(validate_and_expand(&parse_config(&bad_slug).unwrap(), None).is_err());

    // Circle cycle
    let cycle_toml = format!(
        "{FAMILY_TOML}\n[circles.a]\nincludes = [\"circle:b\"]\n[circles.b]\nincludes = [\"circle:a\"]\n"
    );
    assert!(validate_and_expand(&parse_config(&cycle_toml).unwrap(), None).is_err());

    // Circle depth > 8
    let mut deep = FAMILY_TOML.to_owned();
    for i in 0..=9 {
        if i == 0 {
            deep.push_str("\n[circles.d0]\nmembers = [\"human:owen\"]\n");
        } else {
            let _ = write!(
                deep,
                "\n[circles.d{i}]\nincludes = [\"circle:d{}\"]\n",
                i - 1
            );
        }
    }
    assert!(validate_and_expand(&parse_config(&deep).unwrap(), None).is_err());
}

#[test]
fn family_worked_evaluation_proof_table() {
    let policy = CompiledPolicy::compile(&parse_config(FAMILY_TOML).unwrap(), None, 1).unwrap();
    let leo = policy.human_principal("leo").unwrap();
    let maya = policy.human_principal("maya").unwrap();
    let hearth = AuthPrincipal::local_bot(policy.host_id, policy.bot_by_slug("hearth").unwrap().id);
    let finance = vec!["vault:parents-finance".to_owned()];

    // Row 1: leo -> hearth (1:1)
    let ctx_leo = AuthContext {
        actor: hearth,
        delegators: vec![leo],
        channel_viewers: [leo].into_iter().collect(),
        workspace_id: None,
        profile_id: None,
        peer_ceiling: None,
        hops: 0,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: vec![hearth.id],
        policy_generation: 1,
    };
    let eff_leo = evaluate_effective_scope(&policy, &ctx_leo, "hearth", &finance, None);
    assert_eq!(eff_leo.tier, BotCapTier::Chat);
    assert!(!eff_leo.vault_perms.contains_key("vault:parents-finance"));

    // Row 2: maya -> hearth (1:1)
    let ctx_maya = AuthContext {
        actor: hearth,
        delegators: vec![maya],
        channel_viewers: [maya].into_iter().collect(),
        workspace_id: None,
        profile_id: None,
        peer_ceiling: None,
        hops: 0,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: vec![hearth.id],
        policy_generation: 1,
    };
    let eff_maya = evaluate_effective_scope(&policy, &ctx_maya, "hearth", &finance, None);
    assert_eq!(eff_maya.tier, BotCapTier::Act);
    assert_eq!(
        eff_maya.vault_perms["vault:parents-finance"],
        [VaultPerm::Read, VaultPerm::Prime]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );

    // Row 3: maya -> hearth (family channel {maya, leo})
    let ctx_mixed = AuthContext {
        actor: hearth,
        delegators: vec![maya],
        channel_viewers: [maya, leo].into_iter().collect(),
        workspace_id: None,
        profile_id: None,
        peer_ceiling: None,
        hops: 0,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: vec![hearth.id],
        policy_generation: 1,
    };
    let eff_mixed = evaluate_effective_scope(&policy, &ctx_mixed, "hearth", &finance, None);
    assert_eq!(eff_mixed.tier, BotCapTier::Chat);
    assert!(!eff_mixed.vault_perms.contains_key("vault:parents-finance"));

    // Empty viewers fail closed to none.
    let ctx_empty = AuthContext {
        channel_viewers: BTreeSet::new(),
        ..ctx_maya
    };
    assert_eq!(
        evaluate_effective_scope(&policy, &ctx_empty, "hearth", &finance, None).tier,
        BotCapTier::None
    );
}

#[test]
fn multi_hop_intermediate_delegator_attenuation() {
    let mut cfg = parse_config(FAMILY_TOML).unwrap();
    cfg.bots
        .get_mut("tutor")
        .unwrap()
        .policy
        .downward
        .push("bot:hearth".to_owned());
    cfg.grants.bot.push(somad::config::BotGrantConfig {
        subjects: vec!["bot:tutor".to_owned()],
        targets: vec!["bot:hearth".to_owned()],
        tier: BotCapTier::Act,
    });

    // Negative case: tutor lacks parents-finance vault grant.
    let policy_without = CompiledPolicy::compile(&cfg, None, 1).unwrap();
    let maya = policy_without.human_principal("maya").unwrap();
    let tutor = AuthPrincipal::local_bot(
        policy_without.host_id,
        policy_without.bot_by_slug("tutor").unwrap().id,
    );
    let hearth = AuthPrincipal::local_bot(
        policy_without.host_id,
        policy_without.bot_by_slug("hearth").unwrap().id,
    );
    let ctx = AuthContext {
        actor: hearth,
        delegators: vec![maya, tutor],
        channel_viewers: [maya].into_iter().collect(),
        workspace_id: None,
        profile_id: None,
        peer_ceiling: None,
        hops: 1,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: vec![tutor.id, hearth.id],
        policy_generation: 1,
    };
    let finance = vec!["vault:parents-finance".to_owned()];
    let eff_without = evaluate_effective_scope(&policy_without, &ctx, "hearth", &finance, None);
    assert_eq!(eff_without.tier, BotCapTier::Act);
    assert!(
        !eff_without
            .vault_perms
            .contains_key("vault:parents-finance")
    );

    // Positive control: tutor granted {read, prime} on parents-finance.
    cfg.bots.get_mut("tutor").unwrap().vaults.insert(
        "vault:parents-finance".to_owned(),
        vec![VaultPerm::Read, VaultPerm::Prime],
    );
    let policy_with = CompiledPolicy::compile(&cfg, None, 1).unwrap();
    let eff_with = evaluate_effective_scope(&policy_with, &ctx, "hearth", &finance, None);
    assert_eq!(eff_with.tier, BotCapTier::Act);
    assert_eq!(
        eff_with.vault_perms["vault:parents-finance"],
        [VaultPerm::Read, VaultPerm::Prime]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
}

#[test]
fn internal_bot_isolation_and_hop_guards() {
    let policy = CompiledPolicy::compile(&parse_config(ORG_TOML).unwrap(), None, 1).unwrap();
    let lead = policy.bot_by_slug("lead").unwrap();
    let builder = policy.bot_by_slug("builder").unwrap();
    let reviewer = policy.bot_by_slug("reviewer").unwrap();

    // Hidden even for Operator.
    assert!(
        policy
            .visible_bot_for_resolve("reviewer", &ConnectionRole::Operator)
            .is_none()
    );
    assert!(
        policy
            .visible_bot_for_resolve("builder", &ConnectionRole::Operator)
            .is_some()
    );

    // Literal internal_senders + downward/lateral edge allowed.
    assert!(check_internal_bot_route(&policy, lead, reviewer, HandoffDirection::Downward).is_ok());
    assert!(
        check_internal_bot_route(&policy, builder, reviewer, HandoffDirection::Lateral).is_ok()
    );
    // Wrong direction refused.
    assert_eq!(
        check_internal_bot_route(&policy, lead, reviewer, HandoffDirection::Upward),
        Err(ErrorCode::Forbidden)
    );

    // Hop increment, cycle detection, and sub-worker no-reset.
    let base_ctx = AuthContext {
        actor: AuthPrincipal::local_bot(policy.host_id, lead.id),
        delegators: vec![policy.human_principal("dana").unwrap()],
        channel_viewers: [policy.human_principal("dana").unwrap()]
            .into_iter()
            .collect(),
        workspace_id: None,
        profile_id: None,
        peer_ceiling: None,
        hops: 3,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: vec![lead.id],
        policy_generation: 1,
    };
    let h4 =
        advance_hop_context(&policy, &base_ctx, Some("lead"), builder.id, false, None).unwrap();
    assert_eq!(h4.hops, 4);
    // Cycle rejected.
    assert_eq!(
        advance_hop_context(&policy, &h4, Some("builder"), lead.id, false, None),
        Err(ErrorCode::Forbidden)
    );
    // Exceeding max_hops rejected.
    assert_eq!(
        advance_hop_context(&policy, &h4, Some("builder"), reviewer.id, false, None),
        Err(ErrorCode::Forbidden)
    );
    // Sub-worker inherits hops without reset.
    let w1 = advance_hop_context(&policy, &h4, Some("builder"), reviewer.id, true, None).unwrap();
    assert_eq!(w1.hops, 4);
    assert_eq!(w1.worker_depth, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn approvals_secret_scanner_promotion_gate_and_scope_assertion() {
    let policy = CompiledPolicy::compile(&parse_config(ORG_TOML).unwrap(), None, 5).unwrap();
    let dana = policy.human_principal("dana").unwrap();
    let sam = policy.human_principal("sam").unwrap();
    let payload_hash = sha256_hex(b"promote-payload");

    // Human approver in circle:team-platform succeeds.
    assert!(
        decide_approval(
            &policy,
            TransportTrust::LocalUnixOwner,
            &ConnectionRole::Operator,
            &dana,
            "lead",
            &["circle:team-platform".to_owned()],
            &payload_hash,
            &payload_hash,
            5,
        )
        .is_ok()
    );
    // Non-approver, altered payload, PeerTls, and Observer all fail.
    assert_eq!(
        decide_approval(
            &policy,
            TransportTrust::LocalUnixOwner,
            &ConnectionRole::Operator,
            &sam,
            "lead",
            &["circle:team-platform".to_owned()],
            &payload_hash,
            &payload_hash,
            5,
        ),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(
        decide_approval(
            &policy,
            TransportTrust::PeerTls,
            &ConnectionRole::Operator,
            &dana,
            "lead",
            &[],
            &payload_hash,
            &payload_hash,
            5,
        ),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(
        decide_approval(
            &policy,
            TransportTrust::LocalUnixOwner,
            &ConnectionRole::Operator,
            &dana,
            "lead",
            &[],
            &payload_hash,
            &sha256_hex(b"tampered"),
            5,
        ),
        Err(ErrorCode::Forbidden)
    );

    // Secret scanner & 4-rule promotion gate.
    assert!(contains_secret_material(
        "token sdt_0123456789abcdef0123456789abcdef"
    ));
    assert!(!contains_secret_material("ordinary markdown note"));

    let write_perms: BTreeSet<VaultPerm> =
        [VaultPerm::Read, VaultPerm::Write].into_iter().collect();
    let audience: BTreeSet<Uuid> = [dana.id].into_iter().collect();
    let clean_taint = TaintLabel::new(audience.clone(), IntegrityTier::T1VerifiedHuman);
    assert_eq!(
        evaluate_promotion_gate(
            &write_perms,
            false,
            VaultWritePolicy::AutoWithinAudience,
            false,
            &audience,
            &BTreeSet::new(),
            &clean_taint,
            "safe note",
        ),
        PromotionDecision::AutoAdmit
    );
    // Secret triggers Rule 1 Forbidden.
    assert_eq!(
        evaluate_promotion_gate(
            &write_perms,
            false,
            VaultWritePolicy::AutoWithinAudience,
            false,
            &audience,
            &BTreeSet::new(),
            &clean_taint,
            "key: sbt_0123456789abcdef0123456789abcdef",
        ),
        PromotionDecision::Forbidden
    );
    // Audience widening triggers Rule 2 hold.
    let wider: BTreeSet<Uuid> = [dana.id, sam.id].into_iter().collect();
    assert_eq!(
        evaluate_promotion_gate(
            &write_perms,
            false,
            VaultWritePolicy::AutoWithinAudience,
            false,
            &wider,
            &BTreeSet::new(),
            &clean_taint,
            "safe note",
        ),
        PromotionDecision::HeldForPromotionApproval
    );

    // Bilateral peer grant evaluation.
    let sec_host = Uuid::parse_str("019412d0-0000-7000-8000-000000000001").unwrap();
    let remote_alex = AuthPrincipal {
        issuer: sec_host,
        kind: somad::config::PrincipalKind::Human,
        id: Uuid::parse_str("019412d0-0000-7000-8000-000000000010").unwrap(),
    };
    let remote_scanner = Uuid::parse_str("019412d0-0000-7000-8000-000000000025").unwrap();
    let now = now_unix_secs();
    assert!(
        evaluate_outbound_peer_grant(
            &policy,
            "sec-acme",
            &dana,
            "lead",
            remote_scanner,
            PeerAction::HandOff,
            1,
            now,
        )
        .is_ok()
    );
    assert!(
        evaluate_bilateral_peer_grant(
            &policy,
            sec_host,
            &remote_alex,
            "lead",
            PeerAction::HandOff,
            1,
            now,
        )
        .is_ok()
    );
    assert_eq!(
        evaluate_bilateral_peer_grant(
            &policy,
            sec_host,
            &remote_alex,
            "reviewer",
            PeerAction::HandOff,
            1,
            now,
        ),
        Err(ErrorCode::Forbidden)
    );

    // Ed25519 ScopeAssertion sign & verify.
    let tmp = std::env::temp_dir().join(format!("soma-authz-test-{}", Uuid::new_v4()));
    let key = HostSigningKey::load_or_generate(&tmp.join("host.ed25519")).unwrap();
    let ctx = AuthContext {
        actor: dana,
        delegators: vec![dana],
        channel_viewers: [dana].into_iter().collect(),
        workspace_id: None,
        profile_id: None,
        peer_ceiling: None,
        hops: 0,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: Vec::new(),
        policy_generation: 5,
    };
    let assertion = key.mint_assertion(
        HostId::from_uuid(policy.host_id),
        Uuid::now_v7(),
        &ctx,
        BTreeMap::new(),
        Classification::Internal,
        30,
        None,
    );
    assert!(
        assertion
            .verify(&key.verifying_key(), 5, now_unix_secs())
            .is_ok()
    );
    assert_eq!(
        assertion.verify(&key.verifying_key(), 6, now_unix_secs()),
        Err(ErrorCode::Forbidden)
    );
    let _ = std::fs::remove_dir_all(&tmp);
}
