//! End-to-end ADR-0010 Stage 1 tests:
//! - Order-independent GitLab move merge (source-first & destination-first)
//! - Durable two-phase `ExternalCreateIntent` startup recovery (`InFlight -> UnknownOutcome`)
//! - `INV-TRACKER-OBO` (`evaluate_effective_tracker_perms`)
//! - `INV-TRACKER-SECRET-HYGIENE` (TOML inline rejection, `O_NOFOLLOW` `0600` enforcement, redaction)
//! - `INV-TRACKER-UNTRUSTED-TAINT` (immutable ID matching, squatter rejection, taint folding)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;

use somad::authz::{AuthPrincipal, CompiledPolicy, IntegrityTier, TaintLabel};
use somad::config::{BotCapTier, DeploymentMode, PrincipalKind, SomadConfig, TrackerPerm};
use somad::harness::redact_secrets;
use somad::store::EventStore;
use somad::tracker_secrets::{load_owner_only_secret_file, redact_all_secrets};
use somad::tracker_sync::{
    ExternalCreateIntentDraft, ExternalCreateIntentRecord, TrackerCacheCheckpoint,
    bot_tier_allows_tracker_write, classify_external_author, classify_task_changes,
    evaluate_effective_tracker_perms, fold_issue_taint,
};
use synapse::engram::authz::IntegrityTier as WireIntegrityTier;
use synapse::ids::{CommandId, HostId, IssueId, ProjectId, Timestamp};
use synapse::somad::IssuePriority;
use synapse::tracker::{
    ExternalAuthor, ExternalCreateIntentState, NormalizedChangeEvent, NormalizedChangeField,
    NormalizedTask, NormalizedTaskState,
};
use uuid::Uuid;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("soma-tracker-test-{name}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn minimal_config(toml_extra: &str) -> SomadConfig {
    let host_id = Uuid::now_v7();
    let base = format!(
        r#"
schema_version = 1
mode = "standard"

[host]
id = "{host_id}"
name = "soma-test"
key_file = "/tmp/soma-test.key"
listen_unix = "/tmp/soma-test.sock"

{toml_extra}
"#
    );
    toml::from_str(&base).unwrap()
}

#[test]
fn inv_tracker_secret_hygiene_rejects_inline_tokens_bad_perms_and_symlinks() {
    // 1. Inline plaintext token in somad.toml must fail to deserialize (deny_unknown_fields).
    let bad_toml = r#"
schema_version = 1
mode = "standard"

[host]
id = "01950000-0000-7000-8000-000000000001"
name = "soma-test"
key_file = "/tmp/soma-test.key"
listen_unix = "/tmp/soma-test.sock"

[trackers.gh]
kind = "github"
token = "ghp_plaintext_not_allowed"
"#;
    assert!(
        toml::from_str::<SomadConfig>(bad_toml).is_err(),
        "inline plaintext tracker token in somad.toml must be rejected"
    );

    // 2. 0644 secret file rejected; 0600 accepted; symlink rejected under O_NOFOLLOW.
    let dir = temp_dir("secrets");
    let secret_path = dir.join("gh.token");
    fs::write(&secret_path, "ghp_test_token_123456\n").unwrap();
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        load_owner_only_secret_file(&secret_path).is_err(),
        "0644 secret file must be rejected"
    );

    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();
    let loaded = load_owner_only_secret_file(&secret_path).unwrap();
    assert_eq!(loaded.as_str(), "ghp_test_token_123456");

    let link_path = dir.join("gh.link");
    std::os::unix::fs::symlink(&secret_path, &link_path).unwrap();
    assert!(
        load_owner_only_secret_file(&link_path).is_err(),
        "symlinked secret file must be rejected by O_NOFOLLOW"
    );

    // 3. Redaction scrubs all 8 tracker prefixes plus dynamic secrets.
    let sample = "ghp_111111 ghs_222222 gho_333333 ghu_444444 github_pat_555555 \
                  glpat-666666 gloas-777777 gldt-888888 dyn=custom_secret_xyz";
    let redacted = redact_secrets(sample);
    for prefix_val in [
        "111111", "222222", "333333", "444444", "555555", "666666", "777777", "888888",
    ] {
        assert!(
            !redacted.contains(prefix_val),
            "leaked {prefix_val} in {redacted}"
        );
    }
    let dyn_redacted = redact_all_secrets(sample, &["custom_secret_xyz".to_owned()]);
    assert!(!dyn_redacted.contains("custom_secret_xyz"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::similar_names)]
fn inv_tracker_obo_monotonic_intersection_and_peer_empty_default() {
    let alice_id = Uuid::now_v7();
    let bob_id = Uuid::now_v7();
    let bot_id = Uuid::now_v7();
    let cfg = minimal_config(&format!(
        r#"
[principals.alice]
id = "{alice_id}"
kind = "human"

[principals.alice.external]
gh = "4821"

[principals.bob]
id = "{bob_id}"
kind = "human"

[bots.kit]
id = "{bot_id}"
trackers = {{ gh = ["read", "comment", "write", "admin"] }}

[trackers.gh]
kind = "github"
owner = "odonckers"
repo = "soma"
credential_ceiling = ["read", "comment", "write"]

[[grants.tracker]]
subjects = ["human:alice"]
trackers = ["gh"]
perms = ["read", "comment", "write", "admin"]

[[grants.tracker]]
subjects = ["human:bob"]
trackers = ["gh"]
perms = ["read"]
"#
    ));
    let policy = CompiledPolicy::compile(&cfg, None, 1).unwrap();
    let alice = AuthPrincipal::local_human(policy.host_id, alice_id);
    let bob = AuthPrincipal::local_human(policy.host_id, bob_id);
    let kit = AuthPrincipal::local_bot(policy.host_id, bot_id);

    // Credential ceiling strips Admin even for Alice
    let alice_eff = evaluate_effective_tracker_perms(&policy, "gh", &alice, &[], &[], None);
    assert!(alice_eff.contains(&TrackerPerm::Write));
    assert!(!alice_eff.contains(&TrackerPerm::Admin));

    // OBO intersection with Read-only viewer Bob drops Write and Comment
    let obo = evaluate_effective_tracker_perms(&policy, "gh", &alice, &[], &[bob], None);
    assert_eq!(obo, BTreeSet::from([TrackerPerm::Read]));

    // PeerTls empty default tracker_ceiling yields empty perms
    let empty_peer: BTreeMap<String, BTreeSet<TrackerPerm>> = BTreeMap::new();
    let peer_eff =
        evaluate_effective_tracker_perms(&policy, "gh", &alice, &[], &[], Some(&empty_peer));
    assert!(peer_eff.is_empty());

    // Bots never get Admin
    let kit_eff = evaluate_effective_tracker_perms(&policy, "gh", &kit, &[], &[], None);
    assert!(!kit_eff.contains(&TrackerPerm::Admin));
    assert!(kit_eff.contains(&TrackerPerm::Write));
    assert!(bot_tier_allows_tracker_write(BotCapTier::Act));
    assert!(!bot_tier_allows_tracker_write(BotCapTier::Observe));
    assert_eq!(policy.mode, DeploymentMode::Standard);
    assert_eq!(alice.kind, PrincipalKind::Human);
}

#[test]
#[allow(clippy::too_many_lines)]
fn inv_tracker_untrusted_taint_immutable_id_and_snapshot_fail_closed() {
    let alice_id = Uuid::now_v7();
    let bob_id = Uuid::now_v7();
    let cfg = minimal_config(&format!(
        r#"
[principals.alice]
id = "{alice_id}"
kind = "human"
[principals.alice.external]
gl = "4821"

[principals.bob]
id = "{bob_id}"
kind = "human"
[principals.bob.external]
gl = "9000"

[trackers.gl]
kind = "gitlab"
project_path = "group/proj"

[[grants.tracker]]
subjects = ["human:alice"]
trackers = ["gl"]
perms = ["read", "write"]

[[grants.tracker]]
subjects = ["human:bob"]
trackers = ["gl"]
perms = ["read"]
"#
    ));
    let policy = CompiledPolicy::compile(&cfg, None, 1).unwrap();

    // Mapped Write author -> T1VerifiedHuman
    let real_alice = ExternalAuthor {
        external_user_id: "4821".to_owned(),
        username: "alice".to_owned(),
        display_name: None,
        is_bot: false,
    };
    assert_eq!(
        classify_external_author(&policy, "gl", Some(&real_alice)),
        WireIntegrityTier::T1VerifiedHuman
    );

    // Username-rename squatter (same username "alice", different external_user_id) -> T4
    let squatter = ExternalAuthor {
        external_user_id: "999999".to_owned(),
        username: "alice".to_owned(),
        display_name: None,
        is_bot: false,
    };
    assert_eq!(
        classify_external_author(&policy, "gl", Some(&squatter)),
        WireIntegrityTier::T4UntrustedExternal
    );

    // Mapped Read-only author (Bob) lacking Write -> T4
    let bob = ExternalAuthor {
        external_user_id: "9000".to_owned(),
        username: "bob".to_owned(),
        display_name: None,
        is_bot: false,
    };
    assert_eq!(
        classify_external_author(&policy, "gl", Some(&bob)),
        WireIntegrityTier::T4UntrustedExternal
    );

    // Snapshot-only task (changes empty) -> T4
    let mut task = NormalizedTask {
        external_id: "101".to_owned(),
        display: "group/proj#1".to_owned(),
        title: "t".to_owned(),
        body: None,
        state: NormalizedTaskState::Open,
        status_key: "todo".to_owned(),
        labels: vec![],
        author: real_alice.clone(),
        assignee_ids: vec![],
        url: None,
        moved_to_external_id: None,
        status_conflict: None,
        priority: None,
        correlation_marker: None,
        changes: vec![],
        updated_at: "2026-12-30T15:00:00Z".to_owned(),
        upstream_version: "1".to_owned(),
    };
    assert_eq!(
        classify_task_changes(&policy, "gl", &task),
        WireIntegrityTier::T4UntrustedExternal
    );

    // Attributed Write change -> T1VerifiedHuman
    task.changes.push(NormalizedChangeEvent {
        change_id: "c1".to_owned(),
        field: NormalizedChangeField::Status,
        author: Some(real_alice),
        changed_at: "2026-12-30T15:00:00Z".to_owned(),
        from_value: None,
        to_value: None,
    });
    assert_eq!(
        classify_task_changes(&policy, "gl", &task),
        WireIntegrityTier::T1VerifiedHuman
    );

    // Folding a T4 issue into a turn taint downgrades it monotonically
    let issue = synapse::somad::IssueRecord {
        issue_id: IssueId::new_v4(),
        key: synapse::ids::IssueKey::parse("GL-1").unwrap(),
        project_id: ProjectId::new_v4(),
        title: "t".to_owned(),
        description: String::new(),
        status: "todo".to_owned(),
        priority: IssuePriority::Medium,
        parent_id: None,
        stage: None,
        blocked_by: vec![],
        properties: BTreeMap::new(),
        external_ref: None,
        human_assignees: vec![],
        bot_assignee: None,
        labels: vec![],
        sync_state: synapse::tracker::IssueSyncState::Synced,
        source_integrity: WireIntegrityTier::T4UntrustedExternal,
        revision: 1,
        updated_at: Timestamp::parse("2026-12-30T15:00:00Z").unwrap(),
    };
    let folded = fold_issue_taint(
        TaintLabel::new(BTreeSet::new(), IntegrityTier::T1VerifiedHuman),
        &issue,
        &[],
    );
    assert_eq!(folded.integrity_tier, IntegrityTier::T4UntrustedExternal);
}

#[test]
#[allow(clippy::similar_names)]
fn order_independent_gitlab_move_merge_and_startup_intent_recovery() {
    let dir = temp_dir("wal-move-intent");
    let cache_dir = temp_dir("cache-wipe");
    let tracker_uuid = synapse::ids::derive_tracker_uuid(HostId::new_v4(), "gl");
    let proj_id = ProjectId::new_v4();
    let owner = Uuid::now_v7();

    // Write disposable cache checkpoint, then wipe it mid-test.
    TrackerCacheCheckpoint {
        cursor: Some("2026-12-30T15:00:00Z".to_owned()),
        etag: Some("\"etag-9\"".to_owned()),
        last_synced_at: Some("2026-12-30T15:00:00Z".to_owned()),
    }
    .save(&cache_dir, proj_id)
    .unwrap();
    fs::remove_dir_all(&cache_dir).unwrap();

    // Destination-first move merge: 202 materialized provisionally before 101 -> moved_to_id: 202.
    let intent_id = Uuid::now_v7();
    let cmd_id = CommandId::new_v7();
    let canonical_id = {
        let mut store = EventStore::open(&dir).unwrap();
        let prov_id = synapse::ids::derive_tracker_issue_id(tracker_uuid, "202");
        store
            .append(somad::store::StoredEvent::ExternalAliasRecorded {
                alias_key: EventStore::external_alias_key(tracker_uuid, "202"),
                canonical_issue_id: prov_id,
            })
            .unwrap();
        let canon = store
            .reconcile_external_move(tracker_uuid, "101", "202")
            .unwrap();
        assert_eq!(
            store.lookup_external_issue_id(tracker_uuid, "202"),
            Some(canon)
        );
        assert_eq!(store.resolve_issue_id(prov_id), canon);

        // Persist an InFlight ExternalCreateIntent; reopening store must transition it to UnknownOutcome.
        store
            .upsert_create_intent(ExternalCreateIntentRecord {
                intent_id,
                principal_uuid: owner,
                principal_id: "person:owen".to_owned(),
                command_id: cmd_id,
                request_digest: "digest-1".to_owned(),
                tracker_alias: "gl".to_owned(),
                project_id: proj_id,
                correlation_marker: "marker-1".to_owned(),
                draft: ExternalCreateIntentDraft {
                    title: "Recovered issue".to_owned(),
                    description: "body".to_owned(),
                    priority: IssuePriority::High,
                    parent_id: None,
                    stage: None,
                    labels: vec![],
                    human_assignees: vec![],
                    bot_assignee: None,
                },
                state: ExternalCreateIntentState::InFlight,
                created_at: Timestamp::parse("2026-12-30T15:00:00Z").unwrap(),
                resolved_issue_id: None,
                successor_intent_id: None,
                diagnostic: None,
            })
            .unwrap();
        canon
    };

    // Reopen store simulates daemon restart.
    let reopened = EventStore::open(&dir).unwrap();
    assert_eq!(
        reopened.lookup_external_issue_id(tracker_uuid, "202"),
        Some(canonical_id),
        "durable external alias must survive cache wipe and restart"
    );
    let intent = reopened.state().create_intents.get(&intent_id).unwrap();
    assert_eq!(intent.state, ExternalCreateIntentState::UnknownOutcome);

    // Vex #4: check_command enforces ExternalCreateIntent reservation across commands.
    let err = reopened.check_command(owner, cmd_id, "different-digest");
    assert_eq!(err, Err(synapse::error::ErrorCode::CommandIdTaken));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::similar_names, clippy::too_many_lines)]
fn vex_regressions_legacy_wal_internal_comment_labels_and_session_merge() {
    use sha2::{Digest, Sha256};

    // Vex #1: Pre-upgrade WAL entry without ADR-0010 fields must NOT be truncated.
    let dir = temp_dir("legacy-wal");
    let proj_id = ProjectId::new_v4();
    let issue_id = IssueId::new_v4();
    let legacy_event = format!(
        r#"{{"IssueCreated":{{"issue_id":"{issue_id}","key":"ALPHA-1","project_id":"{proj_id}","title":"Legacy issue","description":"pre-upgrade","status":"todo","priority":"medium","parent_id":null,"stage":null,"blocked_by":[],"properties":{{}},"revision":1,"updated_at":"2026-12-30T15:00:00Z"}}}}"#
    );
    let hash = format!("{:x}", Sha256::digest(legacy_event.as_bytes()));
    let wal_line = format!(r#"{{"sequence":1,"event":{legacy_event},"sha256":"{hash}"}}"#);
    fs::write(dir.join("events.wal.jsonl"), format!("{wal_line}\n")).unwrap();

    let mut store = EventStore::open(&dir).unwrap();
    assert!(
        store.state().issues.contains_key(&issue_id),
        "valid pre-upgrade WAL entry must survive EventStore::open"
    );

    // Vex #2: add_comment_with_command persists CommentVisibility::Internal atomically.
    let owner = Uuid::now_v7();
    let daemon = synapse::ids::DaemonName::parse("soma-test").unwrap();
    let origin = EventStore::local_human_origin(daemon.as_str(), "owen", owner);
    let (comment, _) = store
        .add_comment_with_command(
            issue_id,
            None,
            origin,
            "secret note",
            vec![],
            synapse::tracker::CommentVisibility::Internal,
            &BTreeMap::new(),
            Some((owner, CommandId::new_v7(), "c-digest".to_owned())),
        )
        .unwrap();
    assert_eq!(
        comment.visibility,
        synapse::tracker::CommentVisibility::Internal
    );
    assert_eq!(
        store.state().comments.get(&issue_id).unwrap()[0].visibility,
        synapse::tracker::CommentVisibility::Internal
    );

    // Vex #11: Destination-first move merge moves harness_sessions onto canonical_issue_id.
    let prov_id = IssueId::new_v4();
    let bot_id = Uuid::now_v7();
    let tracker_uuid = synapse::ids::derive_tracker_uuid(HostId::new_v4(), "gl");
    store
        .append(somad::store::StoredEvent::ExternalAliasRecorded {
            alias_key: EventStore::external_alias_key(tracker_uuid, "202"),
            canonical_issue_id: prov_id,
        })
        .unwrap();
    store
        .append(somad::store::StoredEvent::HarnessSessionBound {
            key: format!("{prov_id}:{bot_id}"),
            binding: somad::harness::HarnessSessionBinding {
                external_session_id: "sess-1".to_owned(),
                adapter_kind: somad::harness::HarnessKind::Deterministic,
                cwd: std::path::PathBuf::from("/tmp/ws"),
                audience_principals: BTreeSet::new(),
                policy_generation: 1,
                provider_fingerprint: "fp-1".to_owned(),
            },
        })
        .unwrap();
    let canon = store
        .reconcile_external_move(tracker_uuid, "101", "202")
        .unwrap();
    assert!(
        store
            .state()
            .harness_sessions
            .contains_key(&format!("{canon}:{bot_id}")),
        "harness session must follow canonical issue id on move merge"
    );
    assert!(
        !store
            .state()
            .harness_sessions
            .contains_key(&format!("{prov_id}:{bot_id}")),
        "provisional harness session key must be removed"
    );

    // Vex round-4 #8: check_command returns immutable saved CommandRecorded receipt (rev 1),
    // not the mutated current issue (rev 2).
    store
        .append(somad::store::StoredEvent::ProjectUpserted(
            synapse::somad::ProjectRecord {
                project_id: proj_id,
                workspace_id: synapse::ids::WorkspaceId::new_v4(),
                key_prefix: "TST".to_owned(),
                name: "Test".to_owned(),
                execution_mode: synapse::somad::ExecutionMode::InPlace,
                resources: vec![],
                saved_views: vec![],
                lead_thread_id: None,
                private_chat: None,
                tracker_binding: None,
                tracker_health: None,
                revision: 1,
            },
        ))
        .unwrap();
    let create_cmd = CommandId::new_v7();
    let create_digest = "create-digest-1".to_owned();
    let (created_issue, _) = store
        .create_issue_with_command(
            proj_id,
            "probe".to_owned(),
            "desc".to_owned(),
            IssuePriority::Medium,
            None,
            None,
            owner,
            create_cmd,
            create_digest.clone(),
        )
        .unwrap();
    let mut edited = created_issue.clone();
    edited.title = "edited".to_owned();
    edited.revision = 2;
    store
        .append(somad::store::StoredEvent::IssueUpdated(edited))
        .unwrap();
    let replayed = store
        .check_command(owner, create_cmd, &create_digest)
        .unwrap()
        .expect("saved receipt must be returned");
    match replayed {
        synapse::somad::SomadResponse::Issue { issue } => {
            assert_eq!(issue.title, "probe");
            assert_eq!(issue.revision, 1);
        }
        other => panic!("unexpected replay response: {other:?}"),
    }

    // Vex round-4 #2: add_comment_with_command_and_meta persists external_comment_id + Synced.
    let daemon2 = synapse::ids::DaemonName::parse("soma-test").unwrap();
    let origin2 = EventStore::local_human_origin(daemon2.as_str(), "owen", owner);
    let (synced_comment, _) = store
        .add_comment_with_command_and_meta(
            created_issue.issue_id,
            None,
            origin2,
            "synced body",
            vec![],
            synapse::tracker::CommentVisibility::Public,
            Some("702".to_owned()),
            synapse::tracker::IssueSyncState::Synced,
            &BTreeMap::new(),
            Some((owner, CommandId::new_v7(), "sync-c-digest".to_owned())),
        )
        .unwrap();
    assert_eq!(synced_comment.external_comment_id.as_deref(), Some("702"));
    assert_eq!(
        synced_comment.sync_state,
        synapse::tracker::IssueSyncState::Synced
    );

    // Vex round-4 #5: scoped checkpoint isolates distinct upstream bindings.
    let ck_dir = temp_dir("scoped-ck");
    TrackerCacheCheckpoint {
        cursor: Some("2026-12-30T10:00:00Z".to_owned()),
        etag: Some("\"etag-a\"".to_owned()),
        last_synced_at: None,
    }
    .save_scoped(&ck_dir, proj_id, "gl:group/first")
    .unwrap();
    let ck_second = TrackerCacheCheckpoint::load_scoped(&ck_dir, proj_id, "gl:group/second");
    assert!(
        ck_second.cursor.is_none(),
        "rebinding to a different upstream project must not reuse old cursor"
    );
    let _ = fs::remove_dir_all(&ck_dir);

    let _ = fs::remove_dir_all(&dir);
}
