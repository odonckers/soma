//! Integration & security test suite for `crates/engram`.
//!
//! Verifies `INV-AUTH-01`, `03`, `04`, `05`, `06`, `10`, Priming M8/budgets/latency,
//! index rebuild, CLI banner/subcommands, and live Unix socket serving.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use ed25519_dalek::{Signer, SigningKey};
use engram::authz::{
    EffectiveScope, PolicyGenerationStore, RecordAudience, RecordAuthMeta, RecordStatus,
    WritebackDecision, admit_record, contains_secret_material, evaluate_writeback_gate,
    intersect_vault_scope, invalidate_policy_generation, record_issuer_heartbeat,
};
use engram::config::{EngramConfig, sha256_hex};
use engram::index::IndexManager;
use engram::memory_model::run_dream_consolidation;
use engram::priming_engine::run_prime;
use engram::server::EngramCore;
use engram::store::docs::open_confined_mount_path;
use engram::store::minds::{MemoryFrontMatter, StoredMemory};
use engram::time::{now_timestamp, now_unix_secs, unix_secs_to_timestamp};
use synapse::engram::priming::{PrimeBudget, PrimeEvent, PrimeEventKind, PrimeRequest};
use synapse::engram::{
    ApprovalAttestation, DataClassification, EngramClientFrame, EngramRequest, EngramResponse,
    EngramServerFrame, IntegrityTier, MemoryCues, MemoryKind, ScopeAssertion, SensitiveTag,
    SourceRef, TaintLabel, VaultId, VaultPerm, issuer_heartbeat_signing_bytes,
    policy_invalidation_signing_bytes,
};
use synapse::envelopes::RequestEnvelope;
use synapse::error::ErrorCode;
use synapse::framing::{MAX_FRAME_BYTES, MAX_HELLO_BYTES, read_frame, write_frame};
use synapse::handshake::{ClientHello, ClientInfo, ServiceKind, WIRE_MAJOR};
use synapse::ids::{
    BotId, CommandId, HostId, MemoryId, PersonId, RelativeDocPath, RequestId, TurnId, WorkspaceId,
};
use synapse::visibility::{MindScope, Principal, PrincipalSubject};
use uuid::Uuid;

fn tmp_dir(label: &str) -> PathBuf {
    let short = &Uuid::now_v7().simple().to_string()[..8];
    let dir = PathBuf::from(format!("/tmp/et-{label}-{short}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn make_signing_key(seed: u8) -> (SigningKey, String, String) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let pub_bytes = key.verifying_key().to_bytes();
    let pub_hex = hex_encode(&pub_bytes);
    let pub_pin = sha256_hex(&pub_bytes);
    (key, pub_hex, pub_pin)
}

fn sign_assertion(key: &SigningKey, mut a: ScopeAssertion) -> ScopeAssertion {
    let bytes = a.canonical_signing_bytes();
    let sig = key.sign(&bytes);
    a.ed25519_sig = hex_encode(&sig.to_bytes());
    a
}

fn sign_approval(key: &SigningKey, mut a: ApprovalAttestation) -> ApprovalAttestation {
    let bytes = a.canonical_signing_bytes();
    let sig = key.sign(&bytes);
    a.ed25519_sig = hex_encode(&sig.to_bytes());
    a
}

fn sample_memory(
    vault_id: VaultId,
    kind: MemoryKind,
    content: &str,
    audience: RecordAudience,
    classification: DataClassification,
    integrity: IntegrityTier,
) -> StoredMemory {
    StoredMemory {
        meta: MemoryFrontMatter {
            id: MemoryId::from_uuid(Uuid::now_v7()),
            vault_id,
            kind,
            mind: MindScope::Agent {
                id: "hearth".to_owned(),
            },
            source_type: "turn".to_owned(),
            source_trust: "t1_verified_human".to_owned(),
            written_by: "bot:hearth".to_owned(),
            pinned: false,
            superseded_by: None,
            supersedes: None,
            change_note: None,
            valid_to: None,
            use_count: 0,
            last_used_day: None,
            recorded_active_day: 0,
            last_used_active_day: 0,
            successes: 0,
            failures: 0,
            salience: 0.6,
            stability_days: 3.5,
            outcome_salience_set: false,
            gist: None,
            recorded_at: now_timestamp(),
            revision: 1,
            status: Some(RecordStatus::Active),
            audience: Some(audience),
            classification,
            integrity_tier: integrity,
            sensitive_tags: BTreeSet::new(),
            channel_id: None,
            subject_ids: Vec::new(),
            cues: MemoryCues::default(),
            outcome_signals: Vec::new(),
            triggers: Vec::new(),
            source_refs: Vec::new(),
            derived_from: Vec::new(),
            declassified_by: None,
            payload: BTreeMap::new(),
        },
        content: content.to_owned(),
    }
}

#[test]
fn config_validation_rejects_unsafe_postures() {
    let bad_org = r#"
schema_version = 1
mode = "organization"

[server]
id = "019412c0-0000-7000-8000-000000000002"
name = "org-engram"
require_client_mtls_on_tcp = false
"#;
    assert!(EngramConfig::parse_toml(bad_org).is_err());

    let bad_ttl = r#"
schema_version = 1
mode = "standard"

[server]
id = "019412b0-0000-7000-8000-000000000002"
name = "home-engram"

[trust.issuers.nas]
host_id = "019412b0-0000-7000-8000-000000000001"
ed25519_pubkey_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
max_assertion_ttl_secs = 61
"#;
    assert!(EngramConfig::parse_toml(bad_ttl).is_err());

    let missing_ws = r#"
schema_version = 1
mode = "standard"

[server]
id = "019412b0-0000-7000-8000-000000000002"
name = "home-engram"

[vaults.ws]
id = "019412b0-0000-7000-8000-000000000103"
kind = "workspace_docs"
"#;
    assert!(EngramConfig::parse_toml(missing_ws).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn family_obo_and_policy_invalidation_fail_closed() {
    let dir = tmp_dir("obo-revocation");
    let (key, pub_hex, pub_pin) = make_signing_key(7);
    let issuer_id = HostId::new_v4();
    let finance_vault = VaultId::new_v4();
    let ws_id = WorkspaceId::new_v4();
    let ws_vault = VaultId::new_v4();

    let toml_cfg = format!(
        r#"
schema_version = 1
mode = "standard"

[server]
id = "019412b0-0000-7000-8000-000000000002"
name = "home-nas-engram"

[trust.issuers.home-nas]
host_id = "{issuer_id}"
ed25519_pubkey_sha256 = "{pub_pin}"
max_assertion_ttl_secs = 60

[vaults.parents-finance]
id = "{finance_vault}"
kind = "shared_mind"
max_classification = "restricted"
write_policy = "require_approval"

[vaults.ws-homework]
id = "{ws_vault}"
kind = "workspace_docs"
workspace_id = "{ws_id}"
"#
    );
    let cfg = EngramConfig::parse_toml(&toml_cfg).unwrap();
    let mut gen_store = PolicyGenerationStore::load(&dir).unwrap();
    let now = now_unix_secs();
    let issued = unix_secs_to_timestamp(now);
    let expires = unix_secs_to_timestamp(now + 30);

    // Before issuer heartbeat, freshness is unestablished -> fail closed Unavailable.
    let a_maya = sign_assertion(
        &key,
        ScopeAssertion {
            assertion_id: Uuid::new_v4(),
            issuer_host_id: issuer_id,
            issuer_pubkey: pub_hex.clone(),
            turn_id: TurnId::new_v4(),
            actor: Principal {
                subject: PrincipalSubject::Bot {
                    id: BotId::new_v4(),
                },
                display_name: Some("hearth".to_owned()),
            },
            delegators: vec![Principal {
                subject: PrincipalSubject::Person {
                    id: PersonId::new_v4(),
                },
                display_name: Some("maya".to_owned()),
            }],
            channel_viewers: BTreeSet::from(["person:maya".to_owned()]),
            workspace_id: Some(ws_id),
            vault_grants: BTreeMap::from([
                (
                    finance_vault,
                    BTreeSet::from([VaultPerm::Read, VaultPerm::Prime]),
                ),
                (ws_vault, BTreeSet::from([VaultPerm::Read])),
            ]),
            max_classification: DataClassification::Restricted,
            policy_generation: 1,
            issued_at: issued.clone(),
            expires_at: expires.clone(),
            taint: None,
            approval: None,
            ed25519_sig: String::new(),
        },
    );
    let err = intersect_vault_scope(&cfg, &a_maya, &gen_store, now).unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);

    // Establish freshness via signed IssuerHeartbeat.
    let hb_bytes = issuer_heartbeat_signing_bytes(&issuer_id, &pub_hex, 1, &issued);
    let hb_sig = hex_encode(&key.sign(&hb_bytes).to_bytes());
    let floor = record_issuer_heartbeat(
        &cfg,
        &dir,
        &mut gen_store,
        issuer_id,
        &pub_hex,
        1,
        &issued,
        &hb_sig,
        now,
    )
    .unwrap();
    assert_eq!(floor, 1);

    // maya -> hearth (1:1) admitted.
    let scope_maya = intersect_vault_scope(&cfg, &a_maya, &gen_store, now).unwrap();
    assert!(scope_maya.has_vault_perms(finance_vault, &[VaultPerm::Read, VaultPerm::Prime]));

    // Family channel {maya, leo} denies restricted finance record via audience check.
    let mut scope_family = scope_maya.clone();
    scope_family.channel_viewers =
        BTreeSet::from(["person:maya".to_owned(), "person:leo".to_owned()]);
    let parent_rec = RecordAuthMeta {
        vault_id: finance_vault,
        record_id: MemoryId::new_v4(),
        status: RecordStatus::Active,
        audience: RecordAudience::Principals {
            ids: BTreeSet::from(["person:maya".to_owned()]),
        },
        classification: DataClassification::Restricted,
        source_refs: Vec::new(),
        derived_from: Vec::new(),
    };
    let derived_rec = RecordAuthMeta {
        vault_id: finance_vault,
        record_id: MemoryId::new_v4(),
        status: RecordStatus::Active,
        audience: RecordAudience::VaultDefault,
        classification: DataClassification::Internal,
        source_refs: vec![SourceRef {
            vault_id: finance_vault,
            record_id: parent_rec.record_id,
        }],
        derived_from: Vec::new(),
    };
    let lookup = |vid: VaultId, mid: MemoryId| {
        if vid == finance_vault && mid == parent_rec.record_id {
            Some(parent_rec.clone())
        } else {
            None
        }
    };
    assert!(admit_record(
        &scope_maya,
        &derived_rec,
        &[VaultPerm::Read],
        DataClassification::Restricted,
        &lookup,
    ));
    assert!(!admit_record(
        &scope_family,
        &derived_rec,
        &[VaultPerm::Read],
        DataClassification::Restricted,
        &lookup,
    ));

    // Invalidate policy generation to 5 and confirm gen 1 is rejected even after reload.
    let inv_bytes = policy_invalidation_signing_bytes(&issuer_id, &pub_hex, 5, &issued);
    let inv_sig = hex_encode(&key.sign(&inv_bytes).to_bytes());
    let new_floor = invalidate_policy_generation(
        &cfg,
        &dir,
        &mut gen_store,
        issuer_id,
        &pub_hex,
        5,
        &issued,
        &inv_sig,
        now,
    )
    .unwrap();
    assert_eq!(new_floor, 5);
    let err2 = intersect_vault_scope(&cfg, &a_maya, &gen_store, now).unwrap_err();
    assert_eq!(err2.code, ErrorCode::Unauthenticated);

    let reloaded = PolicyGenerationStore::load(&dir).unwrap();
    assert_eq!(reloaded.min_generation(issuer_id), 5);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mounted_dir_confinement_blocks_symlinks_and_read_only_writes() {
    let dir = tmp_dir("mount-confinement");
    let root = dir.join("mount");
    let outside = dir.join("outside.md");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/ok.md"), "# OK\n").unwrap();
    fs::write(&outside, "# SECRET\n").unwrap();
    symlink(&outside, root.join("leaf_link.md")).unwrap();
    let outside_dir = dir.join("outside_dir");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("escape.md"), "# ESCAPE\n").unwrap();
    symlink(&outside_dir, root.join("dir_link")).unwrap();
    let root_link = dir.join("root_link");
    symlink(&root, &root_link).unwrap();

    // Valid read succeeds.
    assert!(
        open_confined_mount_path(
            &root,
            &RelativeDocPath::parse("sub/ok.md").unwrap(),
            true,
            false,
            false,
        )
        .is_ok()
    );
    // Read-only write returns MountReadOnly.
    let err = open_confined_mount_path(
        &root,
        &RelativeDocPath::parse("sub/ok.md").unwrap(),
        true,
        true,
        false,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::MountReadOnly);
    // Leaf symlink, intermediate symlink, and root symlink are all rejected.
    assert!(
        open_confined_mount_path(
            &root,
            &RelativeDocPath::parse("leaf_link.md").unwrap(),
            true,
            false,
            false,
        )
        .is_err()
    );
    assert!(
        open_confined_mount_path(
            &root,
            &RelativeDocPath::parse("dir_link/escape.md").unwrap(),
            true,
            false,
            false,
        )
        .is_err()
    );
    assert!(
        open_confined_mount_path(
            &root_link,
            &RelativeDocPath::parse("sub/ok.md").unwrap(),
            true,
            false,
            false,
        )
        .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn writeback_gate_secret_scanner_t4_and_approval_attestation() {
    let (key, pub_hex, pub_pin) = make_signing_key(9);
    let issuer_id = HostId::new_v4();
    let shared_vault = VaultId::new_v4();
    let agent_vault = VaultId::new_v4();
    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "standard"

[server]
id = "019412b0-0000-7000-8000-000000000002"
name = "home-nas"

[trust.issuers.nas]
host_id = "{issuer_id}"
ed25519_pubkey_sha256 = "{pub_pin}"
max_assertion_ttl_secs = 60

[vaults.shared]
id = "{shared_vault}"
kind = "shared_mind"
write_policy = "require_approval"

[vaults.agent]
id = "{agent_vault}"
kind = "agent_mind"
write_policy = "auto_within_audience"
"#
    ))
    .unwrap();

    assert!(contains_secret_material("token sdt_12345"));
    assert!(contains_secret_material("key sk-abc"));
    assert!(contains_secret_material("aws AKIAIOSFODNN7EXAMPLE"));
    assert!(contains_secret_material("-----BEGIN PRIVATE KEY-----"));

    let mut scope = EffectiveScope {
        principal_id: "bot:hearth".to_owned(),
        is_direct_person: false,
        is_local_owner: false,
        channel_viewers: BTreeSet::from(["person:maya".to_owned()]),
        workspace_id: None,
        vault_perms: BTreeMap::from([
            (
                shared_vault,
                BTreeSet::from([VaultPerm::Read, VaultPerm::Write]),
            ),
            (
                agent_vault,
                BTreeSet::from([VaultPerm::Read, VaultPerm::Write]),
            ),
        ]),
        max_classification: DataClassification::Internal,
        taint: TaintLabel {
            conf_audience: BTreeSet::from(["person:maya".to_owned()]),
            integrity_tier: IntegrityTier::T2Agent,
            sensitive_tags: BTreeSet::new(),
        },
        approval: None,
        issuer_host_id: Some(issuer_id),
    };

    let content = "shared family preference";
    let sha = sha256_hex(content.as_bytes());
    let aud = BTreeSet::from(["person:maya".to_owned()]);

    // Secret refused.
    assert!(matches!(
        evaluate_writeback_gate(
            &cfg,
            &scope,
            agent_vault,
            "use sk-secret",
            "fact",
            &aud,
            &[],
            "x"
        ),
        WritebackDecision::Deny {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    // RequireApproval without attestation denied.
    assert!(matches!(
        evaluate_writeback_gate(&cfg, &scope, shared_vault, content, "fact", &aud, &[], &sha),
        WritebackDecision::Deny {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    // Valid payload-bound ApprovalAttestation allowed with declassified_by.
    scope.approval = Some(sign_approval(
        &key,
        ApprovalAttestation {
            approval_id: Uuid::new_v4(),
            approver_principal_id: "person:maya".to_owned(),
            gate: "promote_memory".to_owned(),
            payload_sha256: sha.clone(),
            approved_at: now_timestamp(),
            reason: Some("ok".to_owned()),
            issuer_host_id: issuer_id,
            issuer_pubkey: pub_hex,
            ed25519_sig: String::new(),
        },
    ));
    assert!(matches!(
        evaluate_writeback_gate(&cfg, &scope, shared_vault, content, "fact", &aud, &[], &sha),
        WritebackDecision::Allow {
            declassified_by: Some(_),
            ..
        }
    ));

    // peer_tainted hard refusal.
    scope.approval = None;
    scope.taint.sensitive_tags.insert(SensitiveTag::PeerTainted);
    assert!(matches!(
        evaluate_writeback_gate(
            &cfg,
            &scope,
            agent_vault,
            content,
            "episode",
            &aud,
            &[],
            &sha
        ),
        WritebackDecision::Deny {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // T4 quarantined as candidate on agent_mind episode, denied on skill.
    scope.taint.sensitive_tags.clear();
    scope.taint.integrity_tier = IntegrityTier::T4UntrustedExternal;
    assert_eq!(
        evaluate_writeback_gate(
            &cfg,
            &scope,
            agent_vault,
            content,
            "episode",
            &aud,
            &[],
            &sha
        ),
        WritebackDecision::QuarantineCandidate
    );
    assert!(matches!(
        evaluate_writeback_gate(&cfg, &scope, agent_vault, content, "skill", &aud, &[], &sha),
        WritebackDecision::Deny {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

#[test]
fn dreaming_isolates_strictly_by_vault_and_audience_hash() {
    let v1 = VaultId::new_v4();
    let v2 = VaultId::new_v4();
    let aud_maya = RecordAudience::Principals {
        ids: BTreeSet::from(["person:maya".to_owned()]),
    };
    let aud_family = RecordAudience::Principals {
        ids: BTreeSet::from(["person:maya".to_owned(), "person:leo".to_owned()]),
    };

    let e1 = sample_memory(
        v1,
        MemoryKind::Episode,
        "ep1",
        aud_maya.clone(),
        DataClassification::Internal,
        IntegrityTier::T1VerifiedHuman,
    );
    let e2 = sample_memory(
        v1,
        MemoryKind::Episode,
        "ep2",
        aud_maya.clone(),
        DataClassification::Confidential,
        IntegrityTier::T3ToolOrDoc,
    );
    let e3 = sample_memory(
        v1,
        MemoryKind::Episode,
        "ep3",
        aud_family,
        DataClassification::Public,
        IntegrityTier::T1VerifiedHuman,
    );
    let e4 = sample_memory(
        v2,
        MemoryKind::Episode,
        "ep4",
        aud_maya,
        DataClassification::Public,
        IntegrityTier::T1VerifiedHuman,
    );

    let refs = vec![&e1, &e2, &e3, &e4];
    let beliefs = run_dream_consolidation(&refs);
    assert_eq!(beliefs.len(), 1);
    let b = &beliefs[0];
    assert_eq!(b.meta.vault_id, v1);
    assert_eq!(b.meta.derived_from, vec![e1.meta.id, e2.meta.id]);
    assert_eq!(b.meta.integrity_tier, IntegrityTier::T3ToolOrDoc);
    assert_eq!(b.meta.classification, DataClassification::Confidential);
}

#[test]
fn priming_m8_person_refusal_standing_hash_audit_and_latency() {
    let dir = tmp_dir("priming-perf");
    let vault_id = VaultId::new_v4();
    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "personal"

[server]
id = "019412a0-0000-7000-8000-000000000002"
name = "macbook-engram"

[vaults.mind]
id = "{vault_id}"
kind = "agent_mind"
"#
    ))
    .unwrap();

    let person_scope = EffectiveScope {
        principal_id: "person:owen".to_owned(),
        is_direct_person: true,
        is_local_owner: true,
        channel_viewers: BTreeSet::from(["person:owen".to_owned()]),
        workspace_id: None,
        vault_perms: BTreeMap::from([(
            vault_id,
            BTreeSet::from([VaultPerm::Read, VaultPerm::Prime, VaultPerm::Write]),
        )]),
        max_classification: DataClassification::Restricted,
        taint: TaintLabel::default(),
        approval: None,
        issuer_host_id: None,
    };

    let req = PrimeRequest {
        channel_id: Some("ch-1".to_owned()),
        event: PrimeEvent {
            kind: PrimeEventKind::Message,
            text: "secret_event_marker schedule meeting".to_owned(),
            subject_ids: Vec::new(),
        },
        budget: PrimeBudget::default(),
        standing_hash: None,
    };

    let mut idx_mgr = IndexManager::default();
    let err = run_prime(
        &cfg,
        &dir,
        &person_scope,
        &req,
        &[],
        &|_, _| None,
        &mut idx_mgr,
    )
    .unwrap_err();
    assert_eq!(err.0, ErrorCode::Forbidden);

    let mut bot_scope = person_scope;
    bot_scope.principal_id = "bot:chief".to_owned();
    bot_scope.is_direct_person = false;

    // Seed 1,000 records and verify sub-50ms p95 priming latency on indexed store.
    let mut records = Vec::with_capacity(1_000);
    for i in 0..1_000 {
        let mut m = sample_memory(
            vault_id,
            if i == 0 {
                MemoryKind::Trait
            } else {
                MemoryKind::Fact
            },
            &format!("memory record {i} about project schedule and meeting alpha"),
            RecordAudience::VaultDefault,
            DataClassification::Internal,
            IntegrityTier::T2Agent,
        );
        if i == 0 {
            m.meta.pinned = true;
        }
        records.push(m);
    }
    let refs: Vec<&StoredMemory> = records.iter().collect();
    let lookup_map: BTreeMap<(VaultId, MemoryId), RecordAuthMeta> = refs
        .iter()
        .map(|m| ((m.meta.vault_id, m.meta.id), m.auth_meta()))
        .collect();
    let lookup = |vid: VaultId, mid: MemoryId| lookup_map.get(&(vid, mid)).cloned();

    // Warm index.
    let first = run_prime(&cfg, &dir, &bot_scope, &req, &refs, &lookup, &mut idx_mgr).unwrap();
    assert!(!first.standing.unchanged && first.standing.text.is_some());

    // Second call with standing_hash omits standing text; warm up hot path before timing.
    let mut req2 = req.clone();
    req2.standing_hash = Some(first.standing.hash.clone());
    let warm = run_prime(&cfg, &dir, &bot_scope, &req2, &refs, &lookup, &mut idx_mgr).unwrap();
    assert!(warm.standing.unchanged && warm.standing.text.is_none());
    let mut latencies_ms = Vec::new();
    for _ in 0..20 {
        let t0 = Instant::now();
        let ans = run_prime(&cfg, &dir, &bot_scope, &req2, &refs, &lookup, &mut idx_mgr).unwrap();
        latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        assert!(ans.standing.unchanged && ans.standing.text.is_none());
    }
    latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p95 = latencies_ms[18];
    let p95_limit_ms = if cfg!(debug_assertions) { 500.0 } else { 50.0 };
    assert!(p95 < p95_limit_ms, "p95 {p95:.2}ms >= {p95_limit_ms:.0}ms");

    // Verify primings.jsonl does NOT contain event.text.
    let audit = fs::read_to_string(dir.join("primings.jsonl")).unwrap();
    assert!(!audit.contains("secret_event_marker"));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_banner_reindex_and_unix_socket_round_trip() {
    let bin = env!("CARGO_BIN_EXE_engram");
    let out = Command::new(bin).output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "engram 0.1.0 (Engram)"
    );

    let dir = tmp_dir("cli-serve");
    let sock = dir.join("engramd.sock");
    let state = dir.join("state");
    let vault_id = VaultId::new_v4();
    let cfg_path = dir.join("engram.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
schema_version = 1
mode = "personal"

[server]
id = "019412a0-0000-7000-8000-000000000002"
name = "cli-engram"
state_dir = "{}"
listen_unix = "{}"

[vaults.mind]
id = "{vault_id}"
kind = "agent_mind"
"#,
            state.display(),
            sock.display()
        ),
    )
    .unwrap();

    // Verify reindex subcommand succeeds and produces clean output.
    let reindex_out = Command::new(bin)
        .args(["reindex", "--config", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(reindex_out.status.success());

    // Start engram serve and perform a framed Synapse Hello + Health RPC.
    let mut child = Command::new(bin)
        .args(["serve", "--config", cfg_path.to_str().unwrap()])
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(sock.exists());

    let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    let hello = EngramClientFrame::Hello(ClientHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Engramd,
        client: ClientInfo {
            name: "engram-test".to_owned(),
            version: "0.1.0".to_owned(),
        },
        requested_capabilities: BTreeSet::new(),
        auth: None,
    });
    write_frame(&mut stream, &hello, MAX_HELLO_BYTES).unwrap();
    let sh: EngramServerFrame = read_frame(&mut stream, MAX_HELLO_BYTES).unwrap();
    assert!(matches!(sh, EngramServerFrame::Hello(_)));

    let health_req = EngramClientFrame::Request(RequestEnvelope {
        id: RequestId(1),
        body: EngramRequest::Health,
    });
    write_frame(&mut stream, &health_req, MAX_FRAME_BYTES).unwrap();
    let resp: EngramServerFrame = read_frame(&mut stream, MAX_FRAME_BYTES).unwrap();
    match resp {
        EngramServerFrame::Response(env) => match env.body {
            EngramResponse::Health {
                status,
                vault_count,
                ..
            } => {
                assert_eq!(status, "ok");
                assert_eq!(vault_count, 1);
            }
            other => panic!("unexpected body: {other:?}"),
        },
        other => panic!("unexpected frame: {other:?}"),
    }

    // Check store lock recovery via restart.
    let _ = child.kill();
    let _ = child.wait();

    let cfg = EngramConfig::load_file(&cfg_path).unwrap();
    let mut core = EngramCore::open(cfg, state).unwrap();
    let _ = core
        .dispatch(
            &EffectiveScope::local_personal_owner(&core.config, core.owner.as_ref().unwrap()),
            EngramRequest::SetWorkingSelf {
                command_id: CommandId::new_v7(),
                mind: MindScope::Person,
                goals: vec!["ship oos-8".to_owned()],
            },
        )
        .unwrap();
    drop(core);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines, clippy::similar_names)]
fn regression_workspace_grant_idf_oracle_idempotency_and_ranking() {
    let dir = tmp_dir("regressions");
    let mind_vault = VaultId::new_v4();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let ws_a_vault = VaultId::new_v4();
    let ws_b_vault = VaultId::new_v4();
    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "personal"

[server]
id = "019412a0-0000-7000-8000-000000000002"
name = "reg-engram"

[vaults.mind]
id = "{mind_vault}"
kind = "agent_mind"

[vaults.wsa]
id = "{ws_a_vault}"
kind = "workspace_docs"
workspace_id = "{ws_a}"

[vaults.wsb]
id = "{ws_b_vault}"
kind = "workspace_docs"
workspace_id = "{ws_b}"
"#
    ))
    .unwrap();
    let mut core = EngramCore::open(cfg.clone(), dir.clone()).unwrap();
    let owner = core.owner.as_ref().unwrap().clone();
    let owner_scope = EffectiveScope::local_personal_owner(&cfg, &owner);

    let EngramResponse::Doc { doc: doc_b } = core
        .dispatch(
            &owner_scope,
            EngramRequest::DocCreate {
                command_id: CommandId::new_v7(),
                scope: synapse::visibility::DocumentScope::Workspace {
                    workspace_id: ws_b,
                    folder_id: None,
                    visibility: synapse::visibility::WorkspaceDocVisibility::Workspace,
                },
                title: "WSB".to_owned(),
                markdown_body: "secret b".to_owned(),
                front_matter: BTreeMap::new(),
            },
        )
        .unwrap()
    else {
        panic!("expected Doc");
    };
    let scoped_a = EffectiveScope {
        principal_id: "bot:a".to_owned(),
        is_direct_person: false,
        is_local_owner: false,
        channel_viewers: BTreeSet::from(["bot:a".to_owned()]),
        workspace_id: Some(ws_a),
        vault_perms: BTreeMap::from([(ws_a_vault, BTreeSet::from([VaultPerm::Read]))]),
        max_classification: DataClassification::Internal,
        taint: TaintLabel::default(),
        approval: None,
        issuer_host_id: None,
    };
    assert_eq!(
        core.dispatch(
            &scoped_a,
            EngramRequest::DocGet {
                doc_id: doc_b.doc_id,
                active_workspace: Some(ws_b),
            },
        )
        .unwrap_err()
        .0,
        ErrorCode::NotFound
    );
    assert_eq!(
        core.dispatch(
            &scoped_a,
            EngramRequest::DocCreate {
                command_id: CommandId::new_v7(),
                scope: synapse::visibility::DocumentScope::Workspace {
                    workspace_id: ws_a,
                    folder_id: None,
                    visibility: synapse::visibility::WorkspaceDocVisibility::Workspace,
                },
                title: "nope".to_owned(),
                markdown_body: "nope".to_owned(),
                front_matter: BTreeMap::new(),
            },
        )
        .unwrap_err()
        .0,
        ErrorCode::NotFound
    );

    let m1 = sample_memory(
        mind_vault,
        MemoryKind::Fact,
        "alpha beta",
        RecordAudience::VaultDefault,
        DataClassification::Internal,
        IntegrityTier::T2Agent,
    );
    let m2 = sample_memory(
        mind_vault,
        MemoryKind::Fact,
        "gamma delta",
        RecordAudience::VaultDefault,
        DataClassification::Restricted,
        IntegrityTier::T2Agent,
    );
    let idx_only_m1 = engram::index::VaultIndex::build(mind_vault, &[&m1], "fp1".to_owned());
    let idx_both = engram::index::VaultIndex::build(mind_vault, &[&m1, &m2], "fp2".to_owned());
    let admitted = BTreeSet::from([m1.meta.id]);
    let s1 = idx_only_m1
        .score_admitted("alpha", &admitted)
        .get(&m1.meta.id)
        .unwrap()
        .0;
    let s2 = idx_both
        .score_admitted("alpha", &admitted)
        .get(&m1.meta.id)
        .unwrap()
        .0;
    assert!((s1 - s2).abs() < 1e-9, "IDF shifted: {s1} vs {s2}");

    let cmd = CommandId::new_v7();
    let req1 = EngramRequest::Remember {
        command_id: cmd,
        kind: MemoryKind::Fact,
        mind: MindScope::Person,
        content: "alpha".to_owned(),
        source_type: "note".to_owned(),
        source_trust: "owner".to_owned(),
        valid_to: None,
        payload: BTreeMap::new(),
        vault_id: None,
        channel_id: None,
        subject_ids: Vec::new(),
        cues: MemoryCues::default(),
        outcome_signals: Vec::new(),
        triggers: Vec::new(),
        derived_from: Vec::new(),
        classification: None,
    };
    core.dispatch(&owner_scope, req1.clone()).unwrap();
    let mut req2 = req1;
    if let EngramRequest::Remember { triggers, .. } = &mut req2 {
        triggers.push("alarm".to_owned());
    }
    assert_eq!(
        core.dispatch(&owner_scope, req2).unwrap_err().0,
        ErrorCode::CommandIdTaken
    );

    let recall_score = |c: &mut EngramCore| -> u32 {
        let EngramResponse::RecallHits { hits } = c
            .dispatch(
                &owner_scope,
                EngramRequest::Recall {
                    query: "alpha".to_owned(),
                    mind: MindScope::Person,
                    kinds: vec![MemoryKind::Fact],
                    limit: 5,
                },
            )
            .unwrap()
        else {
            panic!("expected RecallHits");
        };
        hits[0].score_micro
    };
    let base_score = recall_score(&mut core);
    core.dispatch(
        &owner_scope,
        EngramRequest::SetWorkingSelf {
            command_id: CommandId::new_v7(),
            mind: MindScope::Person,
            goals: vec!["prioritize alpha".to_owned()],
        },
    )
    .unwrap();
    let boosted_score = recall_score(&mut core);
    assert!(
        boosted_score > base_score,
        "expected goal bias boost: {base_score} -> {boosted_score}"
    );

    drop(core);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn regression_rollback_on_io_fault_and_batch_rev_conflicts() {
    use std::os::unix::fs::PermissionsExt;

    let chmod = |path: &std::path::Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let dir = tmp_dir("rollback-faults");
    let mind_vault = VaultId::new_v4();
    let ws = WorkspaceId::new_v4();
    let ws_vault = VaultId::new_v4();
    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "personal"

[server]
id = "019412a0-0000-7000-8000-000000000009"
name = "fault-engram"

[vaults.notes]
id = "{mind_vault}"
kind = "agent_mind"

[vaults.workspace]
id = "{ws_vault}"
kind = "workspace_docs"
workspace_id = "{ws}"
"#
    ))
    .unwrap();

    let remember = |content: &str| EngramRequest::Remember {
        command_id: CommandId::new_v7(),
        kind: MemoryKind::Fact,
        mind: MindScope::Person,
        content: content.to_owned(),
        source_type: "note".to_owned(),
        source_trust: "owner".to_owned(),
        valid_to: None,
        payload: BTreeMap::new(),
        vault_id: None,
        channel_id: None,
        subject_ids: Vec::new(),
        cues: MemoryCues::default(),
        outcome_signals: Vec::new(),
        triggers: Vec::new(),
        derived_from: Vec::new(),
        classification: None,
    };
    let import = |bundle: String| EngramRequest::ImportMarkdown {
        command_id: CommandId::new_v7(),
        mind: MindScope::Person,
        toml_markdown_bundle: bundle,
    };

    for (fault_kind, op, req) in [
        ("ledger", "remember", remember("note")),
        ("event", "remember", remember("note")),
        ("ledger", "import", import("imported".to_owned())),
        ("event", "import", import("imported".to_owned())),
        (
            "event",
            "doc",
            EngramRequest::DocCreate {
                command_id: CommandId::new_v7(),
                scope: synapse::visibility::DocumentScope::Workspace {
                    workspace_id: ws,
                    folder_id: None,
                    visibility: synapse::visibility::WorkspaceDocVisibility::Workspace,
                },
                title: "first".to_owned(),
                markdown_body: "created".to_owned(),
                front_matter: BTreeMap::new(),
            },
        ),
    ] {
        let state = dir.join(format!("{fault_kind}-{op}"));
        let mut core = EngramCore::open(cfg.clone(), state.clone()).unwrap();
        let owner = core.owner.as_ref().unwrap().clone();
        let scope = EffectiveScope::local_personal_owner(&cfg, &owner);
        let events = state.join("events.jsonl");
        fs::write(&events, "").unwrap();
        fs::create_dir_all(state.join("minds").join(mind_vault.to_string())).unwrap();
        if fault_kind == "ledger" {
            chmod(&state, 0o500);
        } else {
            chmod(&events, 0o400);
        }
        let first_res = core.dispatch(&scope, req.clone());
        chmod(&state, 0o700);
        chmod(&events, 0o600);
        assert!(
            first_res.is_err(),
            "{fault_kind}-{op} should fail when persistence target is read-only"
        );
        drop(core);

        let mut core = EngramCore::open(cfg.clone(), state.clone()).unwrap();
        assert_eq!(core.mind_store.all_memories().count(), 0);
        assert!(core.event_log.high_water().is_none());
        let retry_res = core.dispatch(&scope, req);
        assert!(retry_res.is_ok(), "{fault_kind}-{op} retry should succeed");
        assert_eq!(core.event_log.high_water().map(|s| s.0), Some(1));
        if op == "doc" {
            assert_eq!(core.mind_store.all_memories().count(), 0);
        } else {
            assert_eq!(core.mind_store.all_memories().count(), 1);
        }
        drop(core);
    }

    // Batch duplicate / intervening revision conflict checks.
    let src_state = dir.join("batch-src");
    let mut src = EngramCore::open(cfg.clone(), src_state).unwrap();
    let owner = src.owner.as_ref().unwrap().clone();
    let scope = EffectiveScope::local_personal_owner(&cfg, &owner);
    let EngramResponse::Memory { memory } = src.dispatch(&scope, remember("first")).unwrap() else {
        panic!("expected Memory");
    };
    let EngramResponse::MarkdownBundle { bundle: first, .. } = src
        .dispatch(
            &scope,
            EngramRequest::ExportMarkdown {
                mind: MindScope::Person,
            },
        )
        .unwrap()
    else {
        panic!("expected MarkdownBundle");
    };
    src.dispatch(
        &scope,
        EngramRequest::PatchMemory {
            command_id: CommandId::new_v7(),
            id: memory.id,
            base_revision: 1,
            content: "later".to_owned(),
        },
    )
    .unwrap();
    let EngramResponse::MarkdownBundle { bundle: later, .. } = src
        .dispatch(
            &scope,
            EngramRequest::ExportMarkdown {
                mind: MindScope::Person,
            },
        )
        .unwrap()
    else {
        panic!("expected MarkdownBundle");
    };
    let other = first.replace("first", "other");
    drop(src);

    let sep_state = dir.join("separated");
    let mut sep = EngramCore::open(cfg.clone(), sep_state).unwrap();
    assert_eq!(
        sep.dispatch(&scope, import(format!("{first}{later}{other}")))
            .unwrap_err()
            .0,
        ErrorCode::RevisionConflict
    );
    assert_eq!(sep.mind_store.all_memories().count(), 0);
    assert!(sep.event_log.high_water().is_none());
    drop(sep);

    let rev_state = dir.join("reverse");
    let mut rev = EngramCore::open(cfg.clone(), rev_state).unwrap();
    let EngramResponse::Memories { memories } = rev
        .dispatch(&scope, import(format!("{later}{first}")))
        .unwrap()
    else {
        panic!("expected Memories");
    };
    assert_eq!(memories.len(), 1);
    assert_eq!(memories[0].revision, 2);
    assert_eq!(memories[0].content, "later");
    drop(rev);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn regression_sidecar_isolation_and_strict_mutation_guards() {
    let dir = tmp_dir("sidecar-strict");
    let mount_root = dir.join("mount");
    let state = dir.join("state");
    fs::create_dir_all(&mount_root).unwrap();
    let mount_id = synapse::ids::MountId::new_v4();
    let ws = WorkspaceId::new_v4();
    let ws_vault = VaultId::new_v4();
    let cfg = EngramConfig::parse_toml(&format!(
        r#"
schema_version = 1
mode = "personal"

[server]
id = "019412a0-0000-7000-8000-000000000010"
name = "sidecar-engram"

[vaults.docs]
id = "{mount_id}"
kind = "mounted_dir"
path = "{}"
read_only = false

[vaults.workspace]
id = "{ws_vault}"
kind = "workspace_docs"
workspace_id = "{ws}"
"#,
        mount_root.display()
    ))
    .unwrap();
    let mut core = EngramCore::open(cfg.clone(), state.clone()).unwrap();
    let owner = core.owner.as_ref().unwrap().clone();
    let scope = EffectiveScope::local_personal_owner(&cfg, &owner);
    let meta = state.join("doc_meta");

    let EngramResponse::Doc { doc: good } = core
        .dispatch(
            &scope,
            EngramRequest::DocCreate {
                command_id: CommandId::new_v7(),
                scope: synapse::visibility::DocumentScope::Mounted {
                    mount_id,
                    relative_path: RelativeDocPath::parse("note.md").unwrap(),
                },
                title: "note".to_owned(),
                markdown_body: "body".to_owned(),
                front_matter: BTreeMap::new(),
            },
        )
        .unwrap()
    else {
        panic!("expected Doc");
    };
    let EngramResponse::Doc { doc: other } = core
        .dispatch(
            &scope,
            EngramRequest::DocCreate {
                command_id: CommandId::new_v7(),
                scope: synapse::visibility::DocumentScope::Mounted {
                    mount_id,
                    relative_path: RelativeDocPath::parse("other.md").unwrap(),
                },
                title: "other".to_owned(),
                markdown_body: "body".to_owned(),
                front_matter: BTreeMap::new(),
            },
        )
        .unwrap()
    else {
        panic!("expected Doc");
    };

    let other_sidecar = meta.join(format!("{}.json", other.doc_id));
    let mut corrupt = fs::read(&other_sidecar).unwrap();
    corrupt.push(b'!');
    fs::write(&other_sidecar, &corrupt).unwrap();

    let query = synapse::engram::DocScopeQuery::Mounted {
        mount_id,
        prefix: None,
    };
    let EngramResponse::DocSummaries { docs } = core
        .dispatch(
            &scope,
            EngramRequest::DocList {
                query: query.clone(),
            },
        )
        .unwrap()
    else {
        panic!("expected DocSummaries");
    };
    assert_eq!(docs.len(), 1);
    assert_eq!(docs[0].doc_id, good.doc_id);

    let EngramResponse::DocSearchHits { hits } = core
        .dispatch(
            &scope,
            EngramRequest::DocSearch {
                scope: query,
                query: "body".to_owned(),
                limit: 10,
            },
        )
        .unwrap()
    else {
        panic!("expected DocSearchHits");
    };
    assert_eq!(hits.len(), 1);
    assert!(
        core.dispatch(
            &scope,
            EngramRequest::DocGet {
                doc_id: good.doc_id,
                active_workspace: None,
            },
        )
        .is_ok()
    );

    let EngramResponse::Doc { doc: ws_doc } = core
        .dispatch(
            &scope,
            EngramRequest::DocCreate {
                command_id: CommandId::new_v7(),
                scope: synapse::visibility::DocumentScope::Workspace {
                    workspace_id: ws,
                    folder_id: None,
                    visibility: synapse::visibility::WorkspaceDocVisibility::Workspace,
                },
                title: "ws".to_owned(),
                markdown_body: "body".to_owned(),
                front_matter: BTreeMap::new(),
            },
        )
        .unwrap()
    else {
        panic!("expected Doc");
    };
    let ws_sidecar = meta.join(format!("{}.json", ws_doc.doc_id));
    let mut ws_corrupt = fs::read(&ws_sidecar).unwrap();
    ws_corrupt.push(b'!');
    fs::write(&ws_sidecar, &ws_corrupt).unwrap();
    assert_eq!(
        core.dispatch(
            &scope,
            EngramRequest::DocCommentAdd {
                command_id: CommandId::new_v7(),
                doc_id: ws_doc.doc_id,
                parent_comment_id: None,
                anchor: None,
                body: "second".to_owned(),
            },
        )
        .unwrap_err()
        .0,
        ErrorCode::Malformed
    );
    assert_eq!(fs::read(&ws_sidecar).unwrap(), ws_corrupt);

    drop(core);
    let _ = fs::remove_dir_all(&dir);
}
