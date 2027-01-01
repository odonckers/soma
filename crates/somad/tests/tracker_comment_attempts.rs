use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use somad::store::{EventStore, StoredEvent, command_map_key};
use synapse::ids::{CommandId, IssueId, ProjectId};
use synapse::somad::{IssuePriority, ProjectRecord};
use synapse::tracker::{CommentVisibility, IssueSyncState};
use uuid::Uuid;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("soma-{label}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup_store_and_issue(dir: &Path) -> (EventStore, Uuid, IssueId) {
    let mut store = EventStore::open(dir).unwrap();
    let owner = Uuid::new_v4();
    let proj_id = ProjectId::new_v4();
    store
        .append(StoredEvent::ProjectUpserted(ProjectRecord {
            project_id: proj_id,
            workspace_id: synapse::ids::WorkspaceId::new_v4(),
            key_prefix: "R17".to_owned(),
            name: "Round 17".to_owned(),
            execution_mode: synapse::somad::ExecutionMode::InPlace,
            resources: vec![],
            saved_views: vec![],
            lead_thread_id: None,
            private_chat: None,
            tracker_binding: None,
            tracker_health: None,
            revision: 1,
        }))
        .unwrap();
    let (issue, _) = store
        .create_issue_with_command(
            proj_id,
            "reply target".to_owned(),
            "desc".to_owned(),
            IssuePriority::Medium,
            None,
            None,
            owner,
            CommandId::new_v7(),
            "r17-issue-digest".to_owned(),
        )
        .unwrap();
    (store, owner, issue.issue_id)
}

#[test]
fn round17_atomic_initial_comment_attempt_and_flush_marker() {
    let dir = temp_dir("round17-atomic");
    let (mut store, owner, issue_id) = setup_store_and_issue(&dir);

    // Case 1: receipt write fails after initial POST -> pre-POST attempt marker survives reopen.
    let retry_cmd = CommandId::new_v7();
    let retry_digest = "r17-retry-digest".to_owned();
    let attempt_key = command_map_key(owner, retry_cmd.as_uuid());
    store
        .append(StoredEvent::CommentCommandAttempted {
            principal: owner,
            command_id: retry_cmd.as_uuid(),
            in_flight: true,
            request_digest: Some(retry_digest.clone()),
        })
        .unwrap();
    drop(store);

    let mut reopened = EventStore::open(&dir).unwrap();
    assert_eq!(
        reopened
            .state()
            .in_flight_comment_commands
            .get(&attempt_key)
            .map(String::as_str),
        Some(retry_digest.as_str()),
        "unresolved initial AddComment attempt and digest must survive restart"
    );
    assert_eq!(
        reopened.check_command(owner, retry_cmd, &retry_digest),
        Err(synapse::error::ErrorCode::Unavailable),
        "identical unresolved retry must return Unavailable"
    );
    assert_eq!(
        reopened.check_command(owner, retry_cmd, "r17-changed-body-digest"),
        Err(synapse::error::ErrorCode::CommandIdTaken),
        "changed payload reusing unresolved AddComment ID must return CommandIdTaken"
    );
    assert_eq!(
        reopened.check_command(owner, retry_cmd, "r17-sync-project-digest"),
        Err(synapse::error::ErrorCode::CommandIdTaken),
        "cross-RPC reuse (e.g. SyncProject) of unresolved AddComment ID must return CommandIdTaken"
    );

    // Case 2: lost ack commits PendingPush, receipt, cleared command attempt, and flush marker in one WAL batch.
    let daemon = synapse::ids::DaemonName::parse("soma-r17").unwrap();
    let origin = EventStore::local_human_origin(daemon.as_str(), "owen", owner);
    let lost_cmd = CommandId::new_v7();
    let lost_key = command_map_key(owner, lost_cmd.as_uuid());
    reopened
        .append(StoredEvent::CommentCommandAttempted {
            principal: owner,
            command_id: lost_cmd.as_uuid(),
            in_flight: true,
            request_digest: Some("r17-lost-digest".to_owned()),
        })
        .unwrap();
    let (comment, _) = reopened
        .add_comment_with_command_and_extras(
            issue_id,
            None,
            origin,
            "uncertain reply",
            vec![],
            CommentVisibility::Public,
            None,
            IssueSyncState::PendingPush,
            &BTreeMap::new(),
            Some((owner, lost_cmd, "r17-lost-digest".to_owned())),
            |comment_id| {
                vec![
                    StoredEvent::CommentCommandAttempted {
                        principal: owner,
                        command_id: lost_cmd.as_uuid(),
                        in_flight: false,
                        request_digest: None,
                    },
                    StoredEvent::CommentFlushAttempted {
                        comment_id,
                        in_flight: true,
                    },
                ]
            },
        )
        .unwrap();
    drop(reopened);

    let after = EventStore::open(&dir).unwrap();
    assert!(
        !after
            .state()
            .in_flight_comment_commands
            .contains_key(&lost_key),
        "atomic batch must clear in-flight command attempt once comment + flush marker are durable"
    );
    assert!(
        after
            .state()
            .in_flight_comment_flushes
            .contains(&comment.comment_id),
        "atomic batch must keep CommentFlushAttempted in_flight=true with PendingPush"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round19_concurrent_command_reservation_and_receipt_immutability() {
    use synapse::error::ErrorCode;

    let dir = temp_dir("round19-receipt");
    let (mut store, owner, _) = setup_store_and_issue(&dir);
    let cmd = CommandId::new_v7();
    let guard = store
        .reserve_command(owner, cmd, "digest-first")
        .expect("first reservation must succeed");
    assert_eq!(
        store.check_command(owner, cmd, "digest-second"),
        Err(ErrorCode::CommandIdTaken),
        "shared check_command must reject conflicting concurrent RPC with CommandIdTaken"
    );
    assert_eq!(
        store.check_command(owner, cmd, "digest-first"),
        Err(ErrorCode::Unavailable),
        "shared check_command must return Unavailable for identical in-flight RPC"
    );
    assert_eq!(
        store.reserve_command(owner, cmd, "digest-second").err(),
        Some(ErrorCode::CommandIdTaken),
        "concurrent conflicting RPC reusing command ID must fail with CommandIdTaken"
    );
    assert_eq!(
        store.reserve_command(owner, cmd, "digest-first").err(),
        Some(ErrorCode::Unavailable),
        "concurrent identical RPC while first is in flight must return Unavailable"
    );
    let other = CommandId::new_v7();
    assert!(
        store.reserve_command(owner, other, "digest-second").is_ok(),
        "distinct command IDs must run concurrently"
    );
    drop(guard);
    assert!(
        store.reserve_command(owner, cmd, "digest-first").is_ok(),
        "dropping reservation guard must release the command ID"
    );

    // Defense-in-depth: CommandRecorded never overwrites an existing receipt.
    let rcmd = CommandId::new_v7();
    store
        .record_command(
            owner,
            rcmd,
            "digest-a".to_owned(),
            synapse::somad::SomadResponse::Hosts { hosts: vec![] },
        )
        .unwrap();
    store
        .record_command(
            owner,
            rcmd,
            "digest-b".to_owned(),
            synapse::somad::SomadResponse::Bots { bots: vec![] },
        )
        .unwrap();
    assert_eq!(
        store.check_command(owner, rcmd, "digest-a").unwrap(),
        Some(synapse::somad::SomadResponse::Hosts { hosts: vec![] })
    );
    assert_eq!(
        store.check_command(owner, rcmd, "digest-b"),
        Err(ErrorCode::CommandIdTaken)
    );
    let _ = fs::remove_dir_all(&dir);
}
