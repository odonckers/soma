//! Live end-to-end integration tests exercising `soma-client` against the real
//! compiled `soma` Node binary (`crates/somad`) spawned as an external process.
//!
//! Boundary constraint: `soma-client` must never depend on `somad` (not even as
//! a dev-dependency). This test locates or builds the workspace `soma` binary via
//! `CARGO_MANIFEST_DIR` / `SOMA_BIN` and communicates strictly over the Synapse
//! v0.1 Unix socket wire protocol.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Once;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use soma_client::{
    ClientError, ConnectionEvent, ConnectionState, HostConnection, HostEndpoint, ProjectionState,
    ReconnectPolicy, TransportConfig, new_command_id,
};
use synapse::error::ErrorCode;
use synapse::handshake::Capability;
use synapse::somad::{EngramDocGatewayRequest, IssuePriority, SomadSubscriptionTarget};
use uuid::Uuid;

static BUILD_SOMA: Once = Once::new();

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| workspace_root().join("target"), PathBuf::from)
}

fn soma_binary_path() -> PathBuf {
    if let Some(explicit) = std::env::var_os("SOMA_BIN") {
        return PathBuf::from(explicit);
    }
    let bin_name = if cfg!(windows) { "soma.exe" } else { "soma" };
    let path = target_dir().join("debug").join(bin_name);
    if !path.exists() {
        BUILD_SOMA.call_once(|| {
            let status = Command::new("cargo")
                .args(["build", "--locked", "-p", "somad", "--bin", "soma"])
                .current_dir(workspace_root())
                .status()
                .expect("spawn cargo build for soma binary");
            assert!(status.success(), "cargo build -p somad --bin soma failed");
        });
    }
    assert!(
        path.exists(),
        "expected compiled soma binary at {}",
        path.display()
    );
    path
}

fn unique_state_dir() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    // Keep path short enough for macOS Unix socket SUN_LEN (104 bytes).
    PathBuf::from(format!("/tmp/sl-{}-{n}", std::process::id()))
}

fn write_test_config(state_dir: &Path, host_id: Uuid, bot_id: Uuid, ws_id: Uuid, proj_id: Uuid) {
    fs::create_dir_all(state_dir).expect("create state dir");
    let key_file = state_dir.join("keys/host.ed25519");
    let unix_sock = state_dir.join("run/somad.sock");
    let cfg = format!(
        r#"schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "live-test"
key_file = "{key_file}"
listen_unix = "{unix_sock}"
listen_tcp = []

[defaults]
max_hops = 4
worker_max_depth = 3
workers_per_task = 32

[engram]
mode = "disabled"

[bots.chief]
id = "{bot_id}"
contact = "public"
tier_ceiling = "act"

[workspaces.default]
id = "{ws_id}"
display_name = "Default"

[projects.soma]
id = "{proj_id}"
workspace = "default"
key_prefix = "OOS"
name = "soma"

[[projects.soma.workflow]]
key = "todo"
label = "Todo"
category = "todo"
position = 0
starts_run_on_enter = false
allowed_next = ["in_progress"]

[[projects.soma.workflow]]
key = "in_progress"
label = "In Progress"
category = "in_progress"
position = 1
starts_run_on_enter = false
allowed_next = ["todo"]
"#,
        key_file = key_file.display(),
        unix_sock = unix_sock.display(),
    );
    fs::write(state_dir.join("somad.toml"), cfg).expect("write somad.toml");
}

struct SomaProcess {
    child: Child,
}

impl SomaProcess {
    fn spawn(state_dir: &Path) -> Self {
        let bin = soma_binary_path();
        let child = Command::new(bin)
            .args(["up", "--state-dir"])
            .arg(state_dir)
            .arg("--no-engram")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn soma up");
        Self { child }
    }

    fn kill_and_wait(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for SomaProcess {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

async fn wait_for_socket(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() && tokio::net::UnixStream::connect(path).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "soma socket {} did not become ready in time",
        path.display()
    );
}

async fn wait_for_condition<F>(timeout: Duration, description: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for: {description}");
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn live_somad_handshake_rpc_streaming_and_reconnect() {
    let state_dir = unique_state_dir();
    let _ = fs::remove_dir_all(&state_dir);

    let host_id = Uuid::now_v7();
    let bot_id = Uuid::now_v7();
    let ws_id = Uuid::now_v7();
    let proj_id = Uuid::now_v7();
    write_test_config(&state_dir, host_id, bot_id, ws_id, proj_id);

    let sock = state_dir.join("run/somad.sock");
    let mut daemon = SomaProcess::spawn(&state_dir);
    wait_for_socket(&sock, Duration::from_secs(10)).await;

    let endpoint = HostEndpoint::new("live", TransportConfig::Unix { path: sock.clone() })
        .with_reconnect(ReconnectPolicy {
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(250),
            max_attempts: None,
            heartbeat_timeout_factor: 3,
        });
    let conn = HostConnection::connect(endpoint)
        .await
        .expect("connect soma-client to live soma binary");

    // 1. Handshake & capability negotiation.
    let hello = conn.server_hello().expect("server hello");
    assert_eq!(hello.server.host_id.as_uuid(), host_id);
    assert!(hello.capabilities.contains(&Capability::SomadCore));
    assert!(hello.capabilities.contains(&Capability::CursorReplay));

    // 2. Typed RPC round-trips.
    let hosts = conn.list_hosts().await.expect("list_hosts");
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].host_id.as_uuid(), host_id);

    let bots = conn.list_bots().await.expect("list_bots");
    assert_eq!(bots.len(), 1);
    assert_eq!(bots[0].bot_id.as_uuid(), bot_id);
    assert_eq!(
        conn.resolve_bot("chief")
            .await
            .expect("resolve_bot")
            .bot_id
            .as_uuid(),
        bot_id
    );

    let workspaces = conn.list_workspaces().await.expect("list_workspaces");
    assert_eq!(workspaces.len(), 1);
    let projects = conn
        .list_projects(workspaces[0].workspace_id)
        .await
        .expect("list_projects");
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].project_id.as_uuid(), proj_id);

    // 3. Live Directory and Project subscriptions.
    let dir_sub = conn
        .subscribe(SomadSubscriptionTarget::Directory, None, 0)
        .await
        .expect("subscribe directory");
    let proj_sub = conn
        .subscribe(
            SomadSubscriptionTarget::Project {
                project_id: projects[0].project_id,
            },
            None,
            0,
        )
        .await
        .expect("subscribe project");

    wait_for_condition(
        Duration::from_secs(3),
        "initial directory snapshot",
        || matches!(dir_sub.state(), ProjectionState::Directory(d) if d.bots.len() == 1),
    )
    .await;
    wait_for_condition(
        Duration::from_secs(3),
        "initial project snapshot",
        || matches!(proj_sub.state(), ProjectionState::Project(p) if p.project.is_some()),
    )
    .await;

    // 4. Issue CRUD, optimistic concurrency error isolation, comments, and live streaming update.
    let issue = conn
        .create_issue(
            new_command_id(),
            projects[0].project_id,
            "Live e2e issue",
            "Created by soma-client against live soma binary",
            IssuePriority::Medium,
            None,
            None,
        )
        .await
        .expect("create_issue");
    assert_eq!(issue.status, "todo");

    wait_for_condition(Duration::from_secs(3), "live IssueUpdated event", || {
        matches!(proj_sub.state(), ProjectionState::Project(p) if p.issues.contains_key(&issue.issue_id))
    })
    .await;

    let stale = conn
        .transition_issue(new_command_id(), issue.issue_id, 999, "in_progress")
        .await
        .expect_err("stale revision must fail");
    assert!(matches!(
        stale,
        ClientError::Server(ref f) if f.code == ErrorCode::RevisionConflict
    ));

    let moved = conn
        .transition_issue(
            new_command_id(),
            issue.issue_id,
            issue.revision,
            "in_progress",
        )
        .await
        .expect("transition_issue");
    assert_eq!(moved.status, "in_progress");

    wait_for_condition(
        Duration::from_secs(3),
        "live transitioned IssueUpdated event",
        || {
            matches!(
                proj_sub.state(),
                ProjectionState::Project(p)
                    if p.issues.get(&issue.issue_id).is_some_and(|i| i.status == "in_progress")
            )
        },
    )
    .await;

    let comment = conn
        .add_comment(
            new_command_id(),
            issue.issue_id,
            None,
            "verified live",
            vec![],
        )
        .await
        .expect("add_comment");
    assert_eq!(comment.body, "verified live");

    let gw_err = conn
        .engram_doc_gateway(EngramDocGatewayRequest::ListMounts)
        .await
        .expect_err("engram disabled should return EngramUnavailable");
    assert!(matches!(
        gw_err,
        ClientError::Server(ref f) if f.code == ErrorCode::EngramUnavailable
    ));

    let _activity = conn
        .query_activity(None, 20, true)
        .await
        .expect("query_activity with include_full over LocalUnixOwner");

    let (pair_code, _) = conn
        .create_pairing_code(new_command_id(), "e2e-phone")
        .await
        .expect("create_pairing_code");
    assert_ne!(pair_code, "");

    // 5. Reconnect and resume across a real soma process restart.
    let mut events = conn.subscribe_events();
    let state_rx = conn.watch_state();
    daemon.kill_and_wait();

    wait_for_condition(Duration::from_secs(3), "reconnecting state", || {
        matches!(*state_rx.borrow(), ConnectionState::Reconnecting { .. })
    })
    .await;

    let mut restarted = SomaProcess::spawn(&state_dir);
    wait_for_socket(&sock, Duration::from_secs(10)).await;

    let mut reconnected = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(Ok(ConnectionEvent::Connected(_))) =
            tokio::time::timeout(Duration::from_millis(100), events.recv()).await
        {
            reconnected = true;
            break;
        }
        if matches!(*state_rx.borrow(), ConnectionState::Connected(_)) {
            reconnected = true;
            break;
        }
    }
    assert!(reconnected, "client did not reconnect to restarted soma");

    // Verify previously created state survived restart and live streaming resumes.
    let fetched = conn
        .get_issue(issue.issue_id)
        .await
        .expect("get_issue after restart");
    assert_eq!(fetched.status, "in_progress");

    let issue2 = conn
        .create_issue(
            new_command_id(),
            projects[0].project_id,
            "Post-restart issue",
            "Streamed after reconnect",
            IssuePriority::Low,
            None,
            None,
        )
        .await
        .expect("create_issue after restart");

    wait_for_condition(
        Duration::from_secs(5),
        "live IssueUpdated event after reconnect",
        || {
            matches!(
                proj_sub.state(),
                ProjectionState::Project(p)
                    if p.issues.contains_key(&issue.issue_id)
                        && p.issues.contains_key(&issue2.issue_id)
            )
        },
    )
    .await;

    conn.close();
    restarted.kill_and_wait();
    let _ = fs::remove_dir_all(&state_dir);
}
