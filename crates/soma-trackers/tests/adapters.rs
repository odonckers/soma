//! Contract tests for `BuiltinProvider`, `GitHubProvider`, `GitLabProvider`, `RedmineProvider`,
//! and `PluginTrackerStub` (`ADR-0010` Stage 1).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sha2::Sha256;
use soma_trackers::builtin::BuiltinProvider;
use soma_trackers::github::{GitHubConfig, GitHubProvider};
use soma_trackers::gitlab::{GitLabConfig, GitLabProvider};
use soma_trackers::plugin::PluginTrackerStub;
use soma_trackers::redmine::{RedmineConfig, RedmineProvider};
use soma_trackers::{TrackerProvider, redact_tracker_secrets};
use synapse::error::ErrorCode;
use synapse::tracker::{
    CommentVisibility, NormalizedStatusTarget, NormalizedTaskDraft, NormalizedTaskPatch,
    NormalizedTaskState, OboProvenance, StatusMode, TrackerPermWire,
};
use tokio::net::TcpListener;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    path_and_query: String,
    headers: BTreeMap<String, String>,
    body: String,
}

async fn spawn_mock_server<F>(handler: F) -> (String, Arc<Mutex<Vec<RecordedReq>>>)
where
    F: Fn(RecordedReq) -> (StatusCode, Vec<(&'static str, String)>, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = Arc::clone(&recorded);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let recorded_conn = Arc::clone(&recorded_srv);
            let handler_conn = Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let recorded_req = Arc::clone(&recorded_conn);
                    let handler_req = Arc::clone(&handler_conn);
                    async move {
                        let method = req.method().as_str().to_owned();
                        let path_and_query = req.uri().path_and_query().map_or_else(
                            || req.uri().path().to_owned(),
                            |pq| pq.as_str().to_owned(),
                        );
                        let mut headers = BTreeMap::new();
                        for (k, v) in req.headers() {
                            if let Ok(vs) = v.to_str() {
                                headers.insert(k.as_str().to_ascii_lowercase(), vs.to_owned());
                            }
                        }
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(http_body_util::Collected::to_bytes)
                            .unwrap_or_default();
                        let body = String::from_utf8_lossy(&body_bytes).into_owned();
                        let rec = RecordedReq {
                            method,
                            path_and_query,
                            headers,
                            body,
                        };
                        recorded_req.lock().unwrap().push(rec.clone());
                        let (status, resp_headers, resp_body) = handler_req(rec);
                        let mut builder = Response::builder().status(status);
                        for (k, v) in resp_headers {
                            builder = builder.header(k, v);
                        }
                        Ok::<_, hyper::Error>(
                            builder.body(Full::new(Bytes::from(resp_body))).unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    (format!("http://{addr}"), recorded)
}

fn test_obo() -> OboProvenance {
    OboProvenance {
        actor_principal_id: Uuid::now_v7(),
        delegators: Vec::new(),
        on_behalf_of_external_user_id: Some("owen".to_owned()),
        effective_perms: vec![
            TrackerPermWire::Read,
            TrackerPermWire::Comment,
            TrackerPermWire::Write,
        ],
    }
}

#[tokio::test]
async fn builtin_and_plugin_stub_contracts() {
    let builtin = BuiltinProvider::new();
    let desc = builtin.describe().await.unwrap();
    assert_eq!(desc.capabilities.status_mode, StatusMode::NativeFields);
    assert!(desc.capabilities.private_notes);
    assert!(desc.capabilities.optimistic_lock);
    let page = builtin.pull_delta(None, None, 50).await.unwrap();
    assert!(page.not_modified);

    let stub = PluginTrackerStub::new("custom-tracker-plugin", vec![]);
    let err = stub.describe().await.unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
    assert!(err.message.contains("Stage 2"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn github_targeted_label_transitions_conflict_and_private_note_fail_closed() {
    let (base_url, recorded) = spawn_mock_server(|req| match (req.method.as_str(), req.path_and_query.as_str()) {
        ("GET", p) if p.starts_with("/repos/odonckers/soma/issues?") => {
            if req.headers.get("if-none-match").map(String::as_str) == Some("\"etag-1\"") {
                return (StatusCode::NOT_MODIFIED, vec![], String::new());
            }
            let body = json!([
                {
                    "number": 42,
                    "title": "Conflicting labels",
                    "body": "Hello\n<!-- soma-intent:abc-1 -->",
                    "state": "open",
                    "labels": [{"name": "bug"}, {"name": "status:todo"}, {"name": "status:in-progress"}],
                    "user": {"id": 1001, "login": "owen", "type": "User"},
                    "assignees": [{"id": 1001}],
                    "html_url": "https://github.com/odonckers/soma/issues/42",
                    "updated_at": "2026-12-30T15:00:00Z"
                }
            ])
            .to_string();
            (
                StatusCode::OK,
                vec![
                    ("etag", "\"etag-1\"".to_owned()),
                    ("x-ratelimit-remaining", "4999".to_owned()),
                ],
                body,
            )
        }
        ("DELETE", "/repos/odonckers/soma/issues/42/labels/status%3Atodo")
        | ("POST", "/repos/odonckers/soma/issues/42/labels") => {
            (StatusCode::OK, vec![], "[]".to_owned())
        }
        ("PATCH", "/repos/odonckers/soma/issues/42") => {
            let body = json!({
                "number": 42,
                "title": "Conflicting labels",
                "body": "Hello",
                "state": "open",
                "labels": [{"name": "bug"}, {"name": "customer"}, {"name": "status:in-progress"}],
                "user": {"id": 1001, "login": "owen", "type": "User"},
                "assignees": [{"id": 1001}],
                "html_url": "https://github.com/odonckers/soma/issues/42",
                "updated_at": "2026-12-30T15:05:00Z"
            })
            .to_string();
            (StatusCode::OK, vec![("etag", "\"etag-2\"".to_owned())], body)
        }
        ("POST", "/repos/odonckers/soma/issues/42/comments") => {
            let v: Value = serde_json::from_str(&req.body).unwrap();
            let body = json!({
                "id": 9001,
                "body": v["body"],
                "user": {"id": 1001, "login": "owen", "type": "User"},
                "created_at": "2026-12-30T15:06:00Z"
            })
            .to_string();
            (StatusCode::CREATED, vec![], body)
        }
        _ => (StatusCode::NOT_FOUND, vec![], "{}".to_owned()),
    })
    .await;

    let mut cfg = GitHubConfig::new(&base_url, "odonckers", "soma");
    cfg.webhook_secret = Some(Zeroizing::new("whsec_test_123".to_owned()));
    let gh = GitHubProvider::new(cfg, "ghp_secret1234567890".to_owned()).unwrap();

    // 1. Pull delta detects status_conflict and extracts correlation_marker
    let page = gh.pull_delta(None, None, 50).await.unwrap();
    assert!(!page.not_modified);
    assert_eq!(page.etag.as_deref(), Some("\"etag-1\""));
    assert_eq!(page.rate_limit.remaining, Some(4999));
    let task = &page.tasks[0];
    assert_eq!(task.correlation_marker.as_deref(), Some("abc-1"));
    assert_eq!(task.status_conflict.as_ref().unwrap().len(), 2);

    // 2. Conditional 304
    let nm = gh.pull_delta(None, Some("\"etag-1\""), 50).await.unwrap();
    assert!(nm.not_modified);
    assert_eq!(nm.tasks, [] as [synapse::tracker::NormalizedTask; 0]);

    // 3. Targeted transition NEVER calls PUT .../labels
    let target = NormalizedStatusTarget {
        state: NormalizedTaskState::Open,
        status_key: "in_progress".to_owned(),
        state_reason: None,
        remove_status_labels: vec!["status:todo".to_owned()],
    };
    let receipt = gh
        .transition_task(Uuid::now_v7(), "42", None, &target, &test_obo())
        .await
        .unwrap();
    assert_eq!(receipt.task.status_key, "in_progress");
    assert!(receipt.task.labels.contains(&"bug".to_owned()));
    assert!(receipt.task.labels.contains(&"customer".to_owned()));
    let reqs = recorded.lock().unwrap().clone();
    assert!(
        !reqs
            .iter()
            .any(|r| r.method == "PUT" && r.path_and_query.ends_with("/labels")),
        "GitHub transition must never replace all labels via PUT"
    );

    // 4. Internal comment fails closed on GitHub
    let err = gh
        .add_comment(
            Uuid::now_v7(),
            "42",
            None,
            "secret note",
            CommentVisibility::Internal,
            &test_obo(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);

    // 5. Flat reply embeds <!-- soma-parent: <ext_id> -->
    let c = gh
        .add_comment(
            Uuid::now_v7(),
            "42",
            Some("88"),
            "reply body",
            CommentVisibility::Public,
            &test_obo(),
        )
        .await
        .unwrap();
    assert_eq!(c.comment.parent_external_comment_id.as_deref(), Some("88"));

    // 6. Webhook HMAC verification
    let payload = r#"{"issue":{"number":42}}"#;
    let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec_test_123").unwrap();
    mac.update(payload.as_bytes());
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    let mut wh_headers = BTreeMap::new();
    wh_headers.insert("X-Hub-Signature-256".to_owned(), sig);
    let poke = gh.verify_webhook(&wh_headers, "", payload).unwrap();
    assert!(poke.verified);
    assert_eq!(poke.dirty_external_ids, vec!["42"]);

    wh_headers.insert(
        "X-Hub-Signature-256".to_owned(),
        "sha256=deadbeef".to_owned(),
    );
    let bad = gh.verify_webhook(&wh_headers, "", payload).unwrap();
    assert!(!bad.verified);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn gitlab_free_and_premium_modes_discussions_internal_notes_and_webhooks() {
    let (base_url, recorded) = spawn_mock_server(|req| {
        if req.method == "GET"
            && req
                .path_and_query
                .starts_with("/api/v4/projects/group%2Fproj/issues?")
        {
            let body = json!([
                {
                    "id": 101,
                    "iid": 7,
                    "title": "Moved issue",
                    "description": "Body",
                    "state": "closed",
                    "moved_to_id": 202,
                    "labels": ["status::todo", "status::in-progress", "bug"],
                    "author": {"id": 55, "username": "owen", "name": "Owen"},
                    "web_url": "javascript:alert(1)",
                    "updated_at": "2026-12-30T15:00:00Z"
                }
            ])
            .to_string();
            return (StatusCode::OK, vec![], body);
        }
        if req.method == "POST"
            && req.path_and_query == "/api/v4/projects/group%2Fproj/issues/7/discussions"
        {
            let v: Value = serde_json::from_str(&req.body).unwrap();
            let body = json!({
                "id": "disc-1",
                "notes": [{
                    "id": 777,
                    "body": v["body"],
                    "internal": v["internal"],
                    "author": {"id": 55, "username": "owen"},
                    "created_at": "2026-12-30T15:10:00Z"
                }]
            })
            .to_string();
            return (StatusCode::CREATED, vec![], body);
        }
        if req.method == "PUT" && req.path_and_query == "/api/v4/projects/group%2Fproj/issues/7" {
            let body = json!({
                "id": 101,
                "iid": 7,
                "title": "Updated",
                "description": "Body",
                "state": "opened",
                "labels": ["bug", "status::in-review"],
                "author": {"id": 55, "username": "owen"},
                "updated_at": "2026-12-30T15:11:00Z"
            })
            .to_string();
            return (StatusCode::OK, vec![], body);
        }
        (StatusCode::NOT_FOUND, vec![], "{}".to_owned())
    })
    .await;

    // Free/CE mode detects status_conflict and strips javascript: URL
    let mut cfg_ce = GitLabConfig::new(&base_url, "group/proj");
    cfg_ce.scoped_labels = false;
    cfg_ce.webhook_token = Some(Zeroizing::new("gl_wh_tok".to_owned()));
    let gl_ce = GitLabProvider::new(cfg_ce, "glpat-secret987654321".to_owned()).unwrap();
    assert_eq!(gl_ce.capabilities().status_mode, StatusMode::EmulatedLabels);
    let page = gl_ce.pull_delta(None, None, 20).await.unwrap();
    assert_eq!(page.tasks[0].external_id, "101");
    assert_eq!(page.tasks[0].moved_to_external_id.as_deref(), Some("202"));
    assert!(page.tasks[0].status_conflict.is_some());
    assert!(
        page.tasks[0].url.is_none(),
        "javascript: URL must be rejected"
    );

    // Premium mode exposes native_scoped_labels
    let mut cfg_pro = GitLabConfig::new(&base_url, "group/proj");
    cfg_pro.scoped_labels = true;
    let gl_pro = GitLabProvider::new(cfg_pro, "glpat-secret987654321".to_owned()).unwrap();
    assert_eq!(
        gl_pro.capabilities().status_mode,
        StatusMode::NativeScopedLabels
    );

    // Internal note succeeds on GitLab
    let c = gl_ce
        .add_comment(
            Uuid::now_v7(),
            "101",
            None,
            "confidential",
            CommentVisibility::Internal,
            &test_obo(),
        )
        .await
        .unwrap();
    assert_eq!(c.comment.visibility, CommentVisibility::Internal);
    assert_eq!(c.comment.thread_id.as_deref(), Some("disc-1"));

    // Targeted update uses add_labels/remove_labels
    let patch = NormalizedTaskPatch {
        add_labels: vec!["status::in-review".to_owned()],
        remove_labels: vec!["status::todo".to_owned()],
        ..NormalizedTaskPatch::default()
    };
    let _ = gl_ce
        .update_task(Uuid::now_v7(), "101", None, &patch, &test_obo())
        .await
        .unwrap();
    let reqs = recorded.lock().unwrap();
    let put_req = reqs.iter().find(|r| r.method == "PUT").unwrap();
    assert!(put_req.body.contains("add_labels"));
    assert!(put_req.body.contains("remove_labels"));

    // Webhook constant-time token verification
    let mut h = BTreeMap::new();
    h.insert("X-Gitlab-Token".to_owned(), "gl_wh_tok".to_owned());
    let poke = gl_ce
        .verify_webhook(&h, "", r#"{"object_attributes":{"id":101}}"#)
        .unwrap();
    assert!(poke.verified);
    assert_eq!(poke.dirty_external_ids, vec!["101"]);
}

#[tokio::test]
async fn redmine_optimistic_lock_default_false_journals_and_switch_user() {
    let (base_url, recorded) = spawn_mock_server(|req| {
        if req.method == "PUT" && req.path_and_query == "/issues/55.json" {
            if req.body.contains("\"lock_version\":3") {
                return (StatusCode::CONFLICT, vec![], "conflict".to_owned());
            }
            return (StatusCode::NO_CONTENT, vec![], String::new());
        }
        if req.method == "GET" && req.path_and_query.starts_with("/issues/55.json") {
            let body = json!({
                "issue": {
                    "id": 55,
                    "subject": "Redmine task",
                    "description": "Body",
                    "status": {"id": 2, "name": "In Progress"},
                    "author": {"id": 10, "name": "Owen"},
                    "updated_on": "2026-12-30T15:00:00Z",
                    "lock_version": 4,
                    "journals": [{
                        "id": 300,
                        "notes": "Private journal",
                        "private_notes": true,
                        "user": {"id": 10, "name": "Owen"},
                        "created_on": "2026-12-30T15:01:00Z",
                        "details": [{
                            "name": "status_id",
                            "old_value": "1",
                            "new_value": "2"
                        }]
                    }]
                }
            })
            .to_string();
            return (StatusCode::OK, vec![], body);
        }
        (
            StatusCode::TOO_MANY_REQUESTS,
            vec![("retry-after", "30".to_owned())],
            "slow down".to_owned(),
        )
    })
    .await;

    let mut cfg = RedmineConfig::new(&base_url, "ops");
    assert!(
        !cfg.optimistic_lock,
        "Redmine optimistic_lock must default false"
    );
    cfg.status_id_map.insert("in_progress".to_owned(), 2);
    let rm_default = RedmineProvider::new(cfg.clone(), "rm_secret_key".to_owned()).unwrap();
    assert!(!rm_default.capabilities().optimistic_lock);

    // Rate-limit handling on 429
    let err = rm_default.pull_delta(None, None, 10).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);
    assert_eq!(err.retry_after_ms, Some(30_000));

    // Switch-User header and private note
    let c = rm_default
        .add_comment(
            Uuid::now_v7(),
            "55",
            None,
            "internal note",
            CommentVisibility::Internal,
            &test_obo(),
        )
        .await
        .unwrap();
    assert_eq!(c.comment.visibility, CommentVisibility::Internal);
    let put_hdr = recorded
        .lock()
        .unwrap()
        .iter()
        .find(|r| r.method == "PUT")
        .unwrap()
        .headers
        .get("x-redmine-switch-user")
        .cloned();
    assert_eq!(put_hdr.as_deref(), Some("owen"));

    // Opt-in optimistic_lock sends lock_version and surfaces 409 as RevisionConflict
    cfg.optimistic_lock = true;
    let rm_cas = RedmineProvider::new(cfg, "rm_secret_key".to_owned()).unwrap();
    let patch = NormalizedTaskPatch {
        title: Some("Stale".to_owned()),
        ..NormalizedTaskPatch::default()
    };
    let err = rm_cas
        .update_task(Uuid::now_v7(), "55", Some("3"), &patch, &test_obo())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RevisionConflict);

    // Create task draft compiles cleanly
    let _ = NormalizedTaskDraft {
        title: "x".to_owned(),
        body: None,
        status: NormalizedStatusTarget {
            state: NormalizedTaskState::Open,
            status_key: "todo".to_owned(),
            state_reason: None,
            remove_status_labels: vec![],
        },
        labels: vec![],
        assignee_ids: vec![],
        priority: None,
    };
}

#[test]
fn secret_redaction_covers_all_eight_prefixes_and_dynamic_values() {
    let raw = "ghp_1234567890 ghs_abcdef1234 gho_1234567890 ghu_abcdef1234 \
               github_pat_11ABCDEF1234 glpat-abcdef123456 gloas-1234567890 gldt-abcdef123456 \
               dyn=my_redmine_api_key_99";
    let redacted = redact_tracker_secrets(raw, &["my_redmine_api_key_99".to_owned()]);
    for secret in [
        "ghp_1234567890",
        "ghs_abcdef1234",
        "gho_1234567890",
        "ghu_abcdef1234",
        "github_pat_11ABCDEF1234",
        "glpat-abcdef123456",
        "gloas-1234567890",
        "gldt-abcdef123456",
        "my_redmine_api_key_99",
    ] {
        assert!(
            !redacted.contains(secret),
            "secret leaked: {secret} in {redacted}"
        );
    }
}

#[tokio::test]
async fn gitlab_register_external_iid_ignores_other_project_and_routes_replies_to_discussion() {
    let (base_url, recorded) = spawn_mock_server(|req| {
        if req.method == "POST" && req.path_and_query.ends_with("/issues/42/discussions") {
            let body = json!({
                "id": "disc-702",
                "notes": [{
                    "id": 9001,
                    "body": "root",
                    "author": { "id": 1, "username": "alice" },
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                    "internal": false,
                    "discussion_id": "disc-702"
                }]
            });
            return (StatusCode::CREATED, vec![], body.to_string());
        }
        if req.method == "POST"
            && req
                .path_and_query
                .ends_with("/issues/42/discussions/disc-702/notes")
        {
            let body = json!({
                "id": 9002,
                "body": "reply",
                "author": { "id": 1, "username": "alice" },
                "created_at": "2026-01-01T00:01:00Z",
                "updated_at": "2026-01-01T00:01:00Z",
                "internal": false
            });
            return (StatusCode::CREATED, vec![], body.to_string());
        }
        (StatusCode::NOT_FOUND, vec![], "{}".to_owned())
    })
    .await;

    let gl = GitLabProvider::new(
        GitLabConfig {
            base_url,
            project_path: "group/second".to_owned(),
            scoped_labels: true,
            status_prefix: "status".to_owned(),
            webhook_token: None,
        },
        "glpat-test".to_owned(),
    )
    .unwrap();

    // Must ignore IIDs belonging to a different project path after rebinding.
    gl.register_external_iid("9999", "group/first#7");
    let wrong_err = gl
        .add_comment(
            Uuid::now_v7(),
            "9999",
            None,
            "should fail",
            CommentVisibility::Public,
            &test_obo(),
        )
        .await
        .unwrap_err();
    assert_eq!(wrong_err.code, ErrorCode::NotFound);

    // Matching project path succeeds and seeds the IID mapping.
    gl.register_external_iid("500", "group/second#42");
    let root = gl
        .add_comment(
            Uuid::now_v7(),
            "500",
            None,
            "root",
            CommentVisibility::Public,
            &test_obo(),
        )
        .await
        .unwrap();
    assert_eq!(root.comment.external_comment_id, "9001");
    assert_eq!(root.comment.thread_id.as_deref(), Some("disc-702"));

    // Replying with the returned note ID resolves to discussion ID `disc-702`.
    let reply = gl
        .add_comment(
            Uuid::now_v7(),
            "500",
            Some("9001"),
            "reply",
            CommentVisibility::Public,
            &test_obo(),
        )
        .await
        .unwrap();
    assert_eq!(reply.comment.external_comment_id, "9002");
    assert_eq!(reply.comment.thread_id.as_deref(), Some("disc-702"));

    let paths: Vec<String> = recorded
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.path_and_query.clone())
        .collect();
    assert!(
        paths
            .iter()
            .any(|p| p.ends_with("/issues/42/discussions/disc-702/notes")),
        "expected reply posted to discussion endpoint, got: {paths:?}"
    );
}

#[tokio::test]
async fn github_pull_delta_uses_lossless_page_cursor_for_timestamp_ties() {
    let (base_url, recorded) = spawn_mock_server(|req| {
        let is_page_2 = req.path_and_query.contains("&page=2");
        let items = if is_page_2 {
            json!([
                {
                    "number": 3,
                    "title": "Issue 3",
                    "body": "",
                    "state": "open",
                    "labels": [],
                    "assignees": [],
                    "updated_at": "2026-01-01T00:00:00Z",
                    "html_url": "https://example.test/3"
                }
            ])
        } else {
            json!([
                {
                    "number": 1,
                    "title": "Issue 1",
                    "body": "",
                    "state": "open",
                    "labels": [],
                    "assignees": [],
                    "updated_at": "2026-01-01T00:00:00Z",
                    "html_url": "https://example.test/1"
                },
                {
                    "number": 2,
                    "title": "Issue 2",
                    "body": "",
                    "state": "open",
                    "labels": [],
                    "assignees": [],
                    "updated_at": "2026-01-01T00:00:00Z",
                    "html_url": "https://example.test/2"
                }
            ])
        };
        (StatusCode::OK, vec![], items.to_string())
    })
    .await;

    let gh = GitHubProvider::new(
        GitHubConfig {
            base_url,
            owner: "acme".to_owned(),
            repo: "widgets".to_owned(),
            status_prefix: "status:".to_owned(),
            projects_v2_status_field: None,
            webhook_secret: None,
        },
        "ghp_test".to_owned(),
    )
    .unwrap();

    let p1 = gh
        .pull_delta(Some("2026-01-01T00:00:00Z"), None, 2)
        .await
        .unwrap();
    assert_eq!(p1.tasks.len(), 2);
    assert!(p1.has_more);
    assert_eq!(p1.next_cursor.as_deref(), Some("2026-01-01T00:00:00Z|2"));

    let p2 = gh
        .pull_delta(p1.next_cursor.as_deref(), None, 2)
        .await
        .unwrap();
    assert_eq!(p2.tasks.len(), 1);
    assert_eq!(p2.tasks[0].external_id, "3");
    assert!(!p2.has_more);
    assert_eq!(p2.next_cursor.as_deref(), Some("2026-01-01T00:00:00Z"));

    let reqs: Vec<String> = recorded
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.path_and_query.clone())
        .collect();
    assert!(reqs[0].contains("&page=1"));
    assert!(reqs[1].contains("&page=2"));
}
