#![allow(clippy::large_futures)]
//! Integration tests for per-bot provider command & env overrides (OOS-28):
//! 1. Concurrent multi-profile isolation, 3-layer layering, direct-`argv` prepending,
//!    `0600` TOML persistence, session fingerprint isolation, and secrets redaction.
//! 2. Fail-closed mutation authorization (`LocalUnixOwner` + owner/`Approve`) and validation.
//! 3. Actionable missing/non-executable override diagnostics without crashing `SomadNode`.

#![allow(clippy::too_many_lines, clippy::similar_names)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;

use somad::config::{
    HarnessKindConfig, load_config, parse_config, resolve_bot_harness_profile, validate_and_expand,
};
use somad::harness::{
    HarnessKind, HarnessSessionBinding, compute_provider_fingerprint, redact_secrets_with_env,
};
use somad::server::{ConnectionContext, SomadNode};
use synapse::error::ErrorCode;
use synapse::ids::{BotId, CommandId, IssueId, ProjectId, RequestId, ThreadId, WorkspaceId};
use synapse::somad::{BotProviderOverride, IssuePriority, RunState, SomadRequest, SomadResponse};
use synapse::visibility::{ConnectionRole, TransportTrust};
use uuid::Uuid;

fn short_temp_dir(prefix: &str) -> PathBuf {
    let dir = PathBuf::from("/tmp").join(format!(
        "{prefix}-{}",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    let mut perms = fs::metadata(&dir).expect("stat temp dir").permissions();
    perms.set_mode(0o700);
    fs::set_permissions(&dir, perms).expect("chmod 0700 temp dir");
    dir
}

fn write_executable(path: &Path, script: &str) {
    fs::write(path, script).expect("write shim");
    let mut perms = fs::metadata(path).expect("stat shim").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod 0755 shim");
}

fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("create repo dir");
    let run = |args: &[&str]| {
        let out = StdCommand::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Test"]);
    run(&["config", "user.email", "test@example.com"]);
    fs::write(dir.join("README.md"), "hello\n").expect("write readme");
    run(&["add", "README.md"]);
    run(&["commit", "-m", "init"]);
}

async fn owner_ctx(node: &Arc<SomadNode>) -> ConnectionContext {
    let (pid, puuid) = node.owner_principal_identity().await;
    ConnectionContext {
        trust: TransportTrust::LocalUnixOwner,
        role: ConnectionRole::Operator,
        principal_id: pid,
        principal_uuid: puuid,
        scoped_bot: None,
        delegators: Vec::new(),
        capabilities: somad::server::somad_offered_capabilities(),
    }
}

async fn dispatch(
    node: &Arc<SomadNode>,
    ctx: &ConnectionContext,
    req: SomadRequest,
) -> Result<
    (
        SomadResponse,
        Vec<(
            ThreadId,
            synapse::ids::TurnId,
            synapse::ids::ItemId,
            Vec<String>,
        )>,
    ),
    synapse::error::ErrorFrame,
> {
    node.handle_request(ctx, RequestId(1), req).await
}

async fn create_issue_for_project(
    node: &Arc<SomadNode>,
    ctx: &ConnectionContext,
    project_id: ProjectId,
    title: &str,
) -> IssueId {
    let (resp, _) = dispatch(
        node,
        ctx,
        SomadRequest::CreateIssue {
            command_id: CommandId::new_v7(),
            project_id,
            title: title.to_owned(),
            description: "provider override test".to_owned(),
            priority: IssuePriority::Medium,
            parent_id: None,
            stage: None,
            labels: Vec::new(),
            human_assignees: Vec::new(),
            bot_assignee: None,
        },
    )
    .await
    .expect("create issue");
    match resp {
        SomadResponse::Issue { issue } => issue.issue_id,
        other => panic!("unexpected response: {other:?}"),
    }
}

async fn wait_for_run_terminal(
    node: &Arc<SomadNode>,
    run_id: synapse::ids::RunId,
) -> synapse::somad::TaskRunRecord {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let run = {
            let store = node.store.read().await;
            store.state().runs.get(&run_id).cloned()
        };
        if let Some(r) = run
            && matches!(
                r.state,
                RunState::Succeeded | RunState::Failed | RunState::Cancelled
            )
        {
            return r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for run {run_id}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn concurrent_multi_profile_isolation_and_synapse_persistence() {
    let dir = short_temp_dir("s28-mp");
    let repo_dir = dir.join("repo");
    init_git_repo(&repo_dir);

    let work_cfg_dir = dir.join("claude-work");
    let personal_cfg_dir = dir.join("claude-personal");
    fs::create_dir_all(&work_cfg_dir).unwrap();
    fs::create_dir_all(&personal_cfg_dir).unwrap();

    let work_capture = dir.join("work.capture");
    let personal_capture = dir.join("personal.capture");
    let canary = dir.join("must-not-exist");

    let work_shim = dir.join("work-claude");
    let personal_shim = dir.join("personal-claude");
    let shim_script = r#"#!/bin/sh
OUT="$CAPTURE_FILE"
{
  printf "CONFIG=%s\n" "$CLAUDE_CONFIG_DIR"
  printf "GLOBAL=%s\n" "$GLOBAL_SHARED"
  printf "PROFILE=%s\n" "$PROFILE_TIER"
  printf "TOKEN=%s\n" "${WORK_API_TOKEN:-}${PERSONAL_API_TOKEN:-}"
  printf "ARGC=%s\n" "$#"
  i=0
  for a in "$@"; do
    printf "ARG%d=%s\n" "$i" "$a"
    i=$((i + 1))
  done
} > "$OUT"
cat >/dev/null
printf '{"type":"assistant","session_id":"sess-ok","message":{"content":[{"type":"text","text":"ok from %s"}]}}\n' "$PROFILE_TIER"
printf '{"type":"result","subtype":"success","session_id":"sess-ok","result":"ok from %s"}\n' "$PROFILE_TIER"
"#;
    write_executable(&work_shim, shim_script);
    write_executable(&personal_shim, shim_script);

    let host_id = Uuid::now_v7();
    let ws_id = Uuid::now_v7();
    let proj_id = Uuid::now_v7();
    let bot_work_id = Uuid::now_v7();
    let bot_personal_id = Uuid::now_v7();

    let work_secret = "secret-work-token-1234";
    let personal_secret = "secret-personal-token-5678";

    let toml_text = format!(
        r#"
schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "soma-test"
key_file = "keys/host.key"
listen_unix = "run/somad.sock"

[worktrees]
root_dir = "worktrees"
cleanup = "always"

[harnesses]
default = "claude_code"

[harnesses.provider]
args = ["--global-default"]
env = {{ GLOBAL_SHARED = "from-global", PROFILE_TIER = "global" }}

[profiles.work]
harness = "claude_code"

[profiles.work.provider]
env = {{ PROFILE_TIER = "work", CLAUDE_CONFIG_DIR = "{work_cfg_dir}", CAPTURE_FILE = "{work_capture}" }}

[profiles.personal]
harness = "claude_code"

[profiles.personal.provider]
command = "{personal_shim}"
args = ["--profile", "personal"]
env = {{ PROFILE_TIER = "personal", CLAUDE_CONFIG_DIR = "{personal_cfg_dir}", CAPTURE_FILE = "{personal_capture}", PERSONAL_API_TOKEN = "{personal_secret}" }}

[bots.bot-work]
id = "{bot_work_id}"
contact = "public"
tier_ceiling = "act"
profile = "work"

[bots.bot-personal]
id = "{bot_personal_id}"
contact = "public"
tier_ceiling = "act"
profile = "personal"

[workspaces.ws]
id = "{ws_id}"
display_name = "WS"

[projects.proj]
id = "{proj_id}"
workspace = "ws"
key_prefix = "PRJ"
name = "Proj"

[[projects.proj.resources]]
kind = "git_repo"
label = "repo"
locator = "{repo_dir}"
"#,
        work_cfg_dir = work_cfg_dir.display(),
        work_capture = work_capture.display(),
        personal_shim = personal_shim.display(),
        personal_cfg_dir = personal_cfg_dir.display(),
        personal_capture = personal_capture.display(),
        repo_dir = repo_dir.display(),
    );

    let cfg_path = dir.join("somad.toml");
    fs::write(&cfg_path, &toml_text).unwrap();
    let mut perms = fs::metadata(&cfg_path).unwrap().permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&cfg_path, perms).unwrap();

    let raw = parse_config(&toml_text).expect("parse config");
    let node = SomadNode::open_with_config_path(
        raw,
        &dir,
        cfg_path.clone(),
        dir.clone(),
        None,
        Duration::from_millis(10),
    )
    .expect("open node");
    let ctx = owner_ctx(&node).await;

    // Live Synapse mutation for bot-work including shell metacharacters in prepended args.
    let metachar_arg = format!("$(touch {}); echo nope", canary.display());
    let mut work_env = BTreeMap::new();
    work_env.insert("WORK_API_TOKEN".to_owned(), work_secret.to_owned());
    let (set_resp, _) = dispatch(
        &node,
        &ctx,
        SomadRequest::SetBotHarnessConfig {
            command_id: CommandId::new_v7(),
            bot_id: BotId::from_uuid(bot_work_id),
            scope: synapse::somad::BotHarnessScope::MainChat,
            profile_id: None,
            clear_override: false,
            expected_policy_generation: None,
            profile: None,
            clear_profile: false,
            harness: None,
            clear_harness: false,
            provider: Some(BotProviderOverride {
                command: Some(work_shim.display().to_string()),
                args: Some(vec![
                    "--profile".to_owned(),
                    "work".to_owned(),
                    metachar_arg.clone(),
                ]),
                env: work_env,
                model: None,
                clear_model: false,
            }),
        },
    )
    .await
    .expect("set bot-work override");
    let set_json = serde_json::to_string(&set_resp).unwrap();
    assert!(
        !set_json.contains(work_secret),
        "response leaked work secret"
    );
    assert!(
        !set_json.contains(personal_secret),
        "response leaked personal secret"
    );

    // Debug formatting must also mask env values.
    let dbg_str = format!(
        "{:?}",
        BotProviderOverride {
            command: Some("claude".to_owned()),
            args: None,
            env: [("WORK_API_TOKEN".to_owned(), work_secret.to_owned())]
                .into_iter()
                .collect(),
            model: None,
            clear_model: false,
        }
    );
    assert!(!dbg_str.contains(work_secret));
    assert!(dbg_str.contains("[REDACTED]"));

    // Config file on disk must be mode 0600 and round-trip cleanly.
    let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "somad.toml must remain 0600");
    let reloaded = load_config(&cfg_path).expect("reload persisted config");
    validate_and_expand(&reloaded, node.owner.as_ref()).expect("validate persisted config");

    // Verify 3-layer merge & session fingerprint isolation.
    let eff_work = resolve_bot_harness_profile(&reloaded, "bot-work");
    let eff_personal = resolve_bot_harness_profile(&reloaded, "bot-personal");
    assert_eq!(eff_work.kind, HarnessKindConfig::ClaudeCode);
    assert_eq!(
        eff_work.env.get("GLOBAL_SHARED").map(String::as_str),
        Some("from-global")
    );
    assert_eq!(
        eff_work.env.get("PROFILE_TIER").map(String::as_str),
        Some("work")
    );
    assert_eq!(
        eff_personal.env.get("PROFILE_TIER").map(String::as_str),
        Some("personal")
    );
    let fp_work = compute_provider_fingerprint(HarnessKind::ClaudeCode, &eff_work);
    let fp_personal = compute_provider_fingerprint(HarnessKind::ClaudeCode, &eff_personal);
    assert_ne!(fp_work, fp_personal);
    let binding = HarnessSessionBinding {
        adapter_kind: HarnessKind::ClaudeCode,
        external_session_id: "sess-work".to_owned(),
        cwd: repo_dir.clone(),
        audience_principals: BTreeSet::new(),
        policy_generation: 1,
        provider_fingerprint: fp_work.clone(),
    };
    assert!(binding.can_resume(
        HarnessKind::ClaudeCode,
        &repo_dir,
        &BTreeSet::new(),
        1,
        &fp_work
    ));
    assert!(!binding.can_resume(
        HarnessKind::ClaudeCode,
        &repo_dir,
        &BTreeSet::new(),
        1,
        &fp_personal
    ));

    // Dispatch runs on both bots concurrently.
    let issue_work =
        create_issue_for_project(&node, &ctx, ProjectId::from_uuid(proj_id), "Work").await;
    let issue_personal =
        create_issue_for_project(&node, &ctx, ProjectId::from_uuid(proj_id), "Personal").await;

    let (res_work, res_personal) = tokio::join!(
        dispatch(
            &node,
            &ctx,
            SomadRequest::StartRun {
                command_id: CommandId::new_v7(),
                issue_id: issue_work,
                bot_id: BotId::from_uuid(bot_work_id),
            },
        ),
        dispatch(
            &node,
            &ctx,
            SomadRequest::StartRun {
                command_id: CommandId::new_v7(),
                issue_id: issue_personal,
                bot_id: BotId::from_uuid(bot_personal_id),
            },
        ),
    );
    let run_work_id = match res_work.expect("start work run").0 {
        SomadResponse::Run { run } => run.run_id,
        other => panic!("unexpected: {other:?}"),
    };
    let run_personal_id = match res_personal.expect("start personal run").0 {
        SomadResponse::Run { run } => run.run_id,
        other => panic!("unexpected: {other:?}"),
    };

    let done_work = wait_for_run_terminal(&node, run_work_id).await;
    let done_personal = wait_for_run_terminal(&node, run_personal_id).await;
    assert_eq!(done_work.state, RunState::Succeeded);
    assert_eq!(done_personal.state, RunState::Succeeded);
    assert!(
        !canary.exists(),
        "shell metacharacter in args must NEVER be executed"
    );

    let work_cap = fs::read_to_string(&work_capture).expect("read work capture");
    let personal_cap = fs::read_to_string(&personal_capture).expect("read personal capture");
    assert!(work_cap.contains(&format!("CONFIG={}", work_cfg_dir.display())));
    assert!(work_cap.contains("GLOBAL=from-global"));
    assert!(work_cap.contains("PROFILE=work"));
    assert!(work_cap.contains(&format!("TOKEN={work_secret}")));
    assert!(work_cap.contains("ARG0=--profile"));
    assert!(work_cap.contains("ARG1=work"));
    assert!(work_cap.contains(&format!("ARG2={metachar_arg}")));
    assert!(work_cap.contains("ARG3=-p"));

    assert!(personal_cap.contains(&format!("CONFIG={}", personal_cfg_dir.display())));
    assert!(personal_cap.contains("PROFILE=personal"));
    assert!(personal_cap.contains(&format!("TOKEN={personal_secret}")));
    assert!(personal_cap.contains("ARG0=--profile"));
    assert!(personal_cap.contains("ARG1=personal"));
    assert!(personal_cap.contains("ARG2=-p"));

    // Zero secret leakage across Synapse read surfaces and events.wal.jsonl.
    let (bots_resp, _) = dispatch(&node, &ctx, SomadRequest::ListBots).await.unwrap();
    let (get_resp, _) = dispatch(
        &node,
        &ctx,
        SomadRequest::GetBotHarnessConfig {
            bot_id: BotId::from_uuid(bot_work_id),
            scope: synapse::somad::BotHarnessScope::MainChat,
            profile_id: None,
        },
    )
    .await
    .unwrap();
    let (act_resp, _) = dispatch(
        &node,
        &ctx,
        SomadRequest::QueryActivity {
            after: None,
            limit: 100,
            include_full: true,
        },
    )
    .await
    .unwrap();
    let wal_text = fs::read_to_string(dir.join("events.wal.jsonl")).unwrap_or_default();
    for (surface, text) in [
        ("ListBots", serde_json::to_string(&bots_resp).unwrap()),
        (
            "GetBotHarnessConfig",
            serde_json::to_string(&get_resp).unwrap(),
        ),
        ("QueryActivity", serde_json::to_string(&act_resp).unwrap()),
        ("events.wal.jsonl", wal_text),
    ] {
        assert!(!text.contains(work_secret), "{surface} leaked work secret");
        assert!(
            !text.contains(personal_secret),
            "{surface} leaked personal secret"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unauthorized_and_malformed_overrides_fail_closed() {
    let dir = short_temp_dir("s28-authz");
    let host_id = Uuid::now_v7();
    let owner_id = Uuid::now_v7();
    let leo_id = Uuid::now_v7();
    let bot_a_id = Uuid::now_v7();
    let bot_b_id = Uuid::now_v7();

    let toml_text = format!(
        r#"
schema_version = 1
mode = "standard"

[host]
id = "{host_id}"
name = "soma-family"
key_file = "keys/host.key"
listen_unix = "run/somad.sock"

[principals.owner]
id = "{owner_id}"
kind = "human"

[principals.leo]
id = "{leo_id}"
kind = "human"

[circles.owner]
members = ["human:owner"]

[bots.bot-a]
id = "{bot_a_id}"
contact = "public"
tier_ceiling = "act"
harness = "claude_code"

[bots.bot-b]
id = "{bot_b_id}"
contact = "public"
tier_ceiling = "act"
harness = "deterministic"

[[grants.bot]]
subjects = ["human:leo"]
targets = ["bot:bot-a"]
tier = "chat"
"#,
    );

    let cfg_path = dir.join("somad.toml");
    fs::write(&cfg_path, &toml_text).unwrap();
    let raw = parse_config(&toml_text).expect("parse config");
    let node = SomadNode::open_with_config_path(
        raw,
        &dir,
        cfg_path.clone(),
        dir.clone(),
        None,
        Duration::from_millis(10),
    )
    .expect("open node");

    let initial_toml = fs::read_to_string(&cfg_path).unwrap();
    let initial_gen = node.policy.read().await.policy_generation;

    let unauthorized_contexts = vec![
        (
            "local_unix_scoped_agent",
            ConnectionContext {
                trust: TransportTrust::LocalUnixScoped,
                role: ConnectionRole::Agent,
                principal_id: "bot:bot-a".to_owned(),
                principal_uuid: bot_a_id,
                scoped_bot: Some(synapse::ids::AgentSlug::parse("bot-a").unwrap()),
                delegators: Vec::new(),
                capabilities: somad::server::somad_offered_capabilities(),
            },
        ),
        (
            "paired_tls_observer",
            ConnectionContext {
                trust: TransportTrust::PairedTls,
                role: ConnectionRole::Observer,
                principal_id: "human:owner".to_owned(),
                principal_uuid: owner_id,
                scoped_bot: None,
                delegators: Vec::new(),
                capabilities: somad::server::somad_offered_capabilities(),
            },
        ),
        (
            "paired_tls_operator",
            ConnectionContext {
                trust: TransportTrust::PairedTls,
                role: ConnectionRole::Operator,
                principal_id: "human:owner".to_owned(),
                principal_uuid: owner_id,
                scoped_bot: None,
                delegators: Vec::new(),
                capabilities: somad::server::somad_offered_capabilities(),
            },
        ),
        (
            "peer_tls",
            ConnectionContext {
                trust: TransportTrust::PeerTls,
                role: ConnectionRole::Peer,
                principal_id: "peer:remote".to_owned(),
                principal_uuid: Uuid::now_v7(),
                scoped_bot: None,
                delegators: Vec::new(),
                capabilities: somad::server::somad_offered_capabilities(),
            },
        ),
        (
            "local_human_chat_tier_leo",
            ConnectionContext {
                trust: TransportTrust::LocalUnixOwner,
                role: ConnectionRole::Operator,
                principal_id: "human:leo".to_owned(),
                principal_uuid: leo_id,
                scoped_bot: None,
                delegators: Vec::new(),
                capabilities: somad::server::somad_offered_capabilities(),
            },
        ),
    ];

    for (label, ctx) in unauthorized_contexts {
        let get_err = dispatch(
            &node,
            &ctx,
            SomadRequest::GetBotHarnessConfig {
                bot_id: BotId::from_uuid(bot_a_id),
                scope: synapse::somad::BotHarnessScope::MainChat,
                profile_id: None,
            },
        )
        .await
        .expect_err(&format!("{label} get must fail"));
        assert_eq!(get_err.code, ErrorCode::Forbidden, "{label} get error code");

        let set_err = dispatch(
            &node,
            &ctx,
            SomadRequest::SetBotHarnessConfig {
                command_id: CommandId::new_v7(),
                bot_id: BotId::from_uuid(bot_a_id),
                scope: synapse::somad::BotHarnessScope::MainChat,
                profile_id: None,
                clear_override: false,
                expected_policy_generation: None,
                profile: None,
                clear_profile: false,
                harness: None,
                clear_harness: false,
                provider: Some(BotProviderOverride {
                    command: Some("/bin/true".to_owned()),
                    args: None,
                    env: BTreeMap::new(),
                    model: None,
                    clear_model: false,
                }),
            },
        )
        .await
        .expect_err(&format!("{label} set must fail"));
        assert_eq!(set_err.code, ErrorCode::Forbidden, "{label} set error code");
    }

    // Malformed payloads from authorized owner must fail closed without mutating disk or epoch.
    let owner = ConnectionContext {
        trust: TransportTrust::LocalUnixOwner,
        role: ConnectionRole::Operator,
        principal_id: "human:owner".to_owned(),
        principal_uuid: owner_id,
        scoped_bot: None,
        delegators: Vec::new(),
        capabilities: somad::server::somad_offered_capabilities(),
    };

    for (label, bot_id, provider, expected_gen, expected_code) in [
        (
            "relative_command",
            bot_a_id,
            Some(BotProviderOverride {
                command: Some("./evil.sh".to_owned()),
                args: None,
                env: BTreeMap::new(),
                model: None,
                clear_model: false,
            }),
            None,
            ErrorCode::Malformed,
        ),
        (
            "deterministic_command",
            bot_b_id,
            Some(BotProviderOverride {
                command: Some("/bin/true".to_owned()),
                args: None,
                env: BTreeMap::new(),
                model: None,
                clear_model: false,
            }),
            None,
            ErrorCode::Malformed,
        ),
        (
            "ld_preload_env",
            bot_a_id,
            Some(BotProviderOverride {
                command: None,
                args: None,
                env: [("LD_PRELOAD".to_owned(), "/tmp/x.so".to_owned())]
                    .into_iter()
                    .collect(),
                model: None,
                clear_model: false,
            }),
            None,
            ErrorCode::Malformed,
        ),
        (
            "bash_env",
            bot_a_id,
            Some(BotProviderOverride {
                command: None,
                args: None,
                env: [("BASH_ENV".to_owned(), "/tmp/rc".to_owned())]
                    .into_iter()
                    .collect(),
                model: None,
                clear_model: false,
            }),
            None,
            ErrorCode::Malformed,
        ),
        (
            "stale_policy_generation",
            bot_a_id,
            Some(BotProviderOverride {
                command: Some("/bin/true".to_owned()),
                args: None,
                env: BTreeMap::new(),
                model: None,
                clear_model: false,
            }),
            Some(initial_gen.saturating_add(99)),
            ErrorCode::RevisionConflict,
        ),
    ] {
        let err = dispatch(
            &node,
            &owner,
            SomadRequest::SetBotHarnessConfig {
                command_id: CommandId::new_v7(),
                bot_id: BotId::from_uuid(bot_id),
                scope: synapse::somad::BotHarnessScope::MainChat,
                profile_id: None,
                clear_override: false,
                expected_policy_generation: expected_gen,
                profile: None,
                clear_profile: false,
                harness: None,
                clear_harness: false,
                provider,
            },
        )
        .await
        .expect_err(&format!("{label} must fail"));
        assert_eq!(err.code, expected_code, "{label} code mismatch");
    }

    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), initial_toml);
    assert_eq!(node.policy.read().await.policy_generation, initial_gen);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn missing_and_non_executable_command_diagnostics_keep_node_alive() {
    let dir = short_temp_dir("s28-diag");
    let repo_dir = dir.join("repo");
    init_git_repo(&repo_dir);

    let non_exec = dir.join("not-executable");
    fs::write(&non_exec, "#!/bin/sh\necho hi\n").unwrap();
    let mut perms = fs::metadata(&non_exec).unwrap().permissions();
    perms.set_mode(0o644);
    fs::set_permissions(&non_exec, perms).unwrap();

    let host_id = Uuid::now_v7();
    let ws_id = Uuid::now_v7();
    let proj_id = Uuid::now_v7();
    let broken_id = Uuid::now_v7();
    let healthy_id = Uuid::now_v7();
    let secret_val = "sk-ant-supersecret-9999";

    let toml_text = format!(
        r#"
schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "soma-diag"
key_file = "keys/host.key"
listen_unix = "run/somad.sock"

[worktrees]
root_dir = "worktrees"
cleanup = "always"

[bots.broken]
id = "{broken_id}"
contact = "public"
tier_ceiling = "act"
harness = "claude_code"

[bots.broken.provider]
command = "/nonexistent/claude-missing"
env = {{ ANTHROPIC_API_KEY = "{secret_val}" }}

[bots.healthy]
id = "{healthy_id}"
contact = "public"
tier_ceiling = "act"
harness = "deterministic"

[workspaces.ws]
id = "{ws_id}"
display_name = "WS"

[projects.proj]
id = "{proj_id}"
workspace = "ws"
key_prefix = "PRJ"
name = "Proj"

[[projects.proj.resources]]
kind = "git_repo"
label = "repo"
locator = "{repo_dir}"
"#,
        repo_dir = repo_dir.display(),
    );

    let cfg_path = dir.join("somad.toml");
    fs::write(&cfg_path, &toml_text).unwrap();
    let raw = parse_config(&toml_text).expect("parse config");
    let node = SomadNode::open_with_config_path(
        raw,
        &dir,
        cfg_path.clone(),
        dir.clone(),
        None,
        Duration::from_millis(10),
    )
    .expect("open node");
    let ctx = owner_ctx(&node).await;

    for (label, cmd, expected_substr) in [
        (
            "missing_absolute",
            "/nonexistent/claude-missing",
            "does not exist",
        ),
        ("missing_bare", "missing-provider-bin-xyz", "PATH"),
        (
            "non_executable",
            &*non_exec.to_string_lossy(),
            "not executable",
        ),
    ] {
        dispatch(
            &node,
            &ctx,
            SomadRequest::SetBotHarnessConfig {
                command_id: CommandId::new_v7(),
                bot_id: BotId::from_uuid(broken_id),
                scope: synapse::somad::BotHarnessScope::MainChat,
                profile_id: None,
                clear_override: false,
                expected_policy_generation: None,
                profile: None,
                clear_profile: false,
                harness: None,
                clear_harness: false,
                provider: Some(BotProviderOverride {
                    command: Some(cmd.to_owned()),
                    args: None,
                    env: [("ANTHROPIC_API_KEY".to_owned(), secret_val.to_owned())]
                        .into_iter()
                        .collect(),
                    model: None,
                    clear_model: false,
                }),
            },
        )
        .await
        .expect("set broken override");

        let issue_id =
            create_issue_for_project(&node, &ctx, ProjectId::from_uuid(proj_id), label).await;
        let (resp, _) = dispatch(
            &node,
            &ctx,
            SomadRequest::StartRun {
                command_id: CommandId::new_v7(),
                issue_id,
                bot_id: BotId::from_uuid(broken_id),
            },
        )
        .await
        .expect("start broken run");
        let run_id = match resp {
            SomadResponse::Run { run } => run.run_id,
            other => panic!("unexpected: {other:?}"),
        };
        let done = wait_for_run_terminal(&node, run_id).await;
        assert_eq!(done.state, RunState::Failed, "{label} should fail cleanly");

        let logs = {
            let store = node.store.read().await;
            store
                .state()
                .run_logs
                .get(&run_id)
                .cloned()
                .unwrap_or_default()
        };
        let stderr_text = logs
            .lines
            .iter()
            .filter(|l| l.stream == "stderr")
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            stderr_text.contains(expected_substr),
            "{label}: expected '{expected_substr}' in stderr, got: {stderr_text}"
        );
        assert!(
            stderr_text.contains("bots.broken.provider.command"),
            "{label}: expected config hint in stderr, got: {stderr_text}"
        );
        assert!(
            !stderr_text.contains(secret_val),
            "{label}: stderr leaked secret"
        );
    }

    // Sibling healthy bot still executes normally on the same node.
    let healthy_issue =
        create_issue_for_project(&node, &ctx, ProjectId::from_uuid(proj_id), "Healthy").await;
    let (resp, _) = dispatch(
        &node,
        &ctx,
        SomadRequest::StartRun {
            command_id: CommandId::new_v7(),
            issue_id: healthy_issue,
            bot_id: BotId::from_uuid(healthy_id),
        },
    )
    .await
    .expect("start healthy run");
    let healthy_run_id = match resp {
        SomadResponse::Run { run } => run.run_id,
        other => panic!("unexpected: {other:?}"),
    };
    let done_healthy = wait_for_run_terminal(&node, healthy_run_id).await;
    assert_eq!(done_healthy.state, RunState::Succeeded);

    // Direct redaction unit assertion for env secret masking.
    let env_map: BTreeMap<String, String> =
        [("CUSTOM_TOKEN".to_owned(), "my-secret-42".to_owned())]
            .into_iter()
            .collect();
    let redacted = redact_secrets_with_env("failed with my-secret-42 and sk-ant-xyz123", &env_map);
    assert!(!redacted.contains("my-secret-42"));
    assert!(!redacted.contains("xyz123"));

    // Activity contains harness.run.failed.
    let (act, _) = dispatch(
        &node,
        &ctx,
        SomadRequest::QueryActivity {
            after: None,
            limit: 100,
            include_full: true,
        },
    )
    .await
    .unwrap();
    if let SomadResponse::Activity { entries } = act {
        assert!(entries.iter().any(|e| e.action == "harness.run.failed"));
    } else {
        panic!("expected Activity response");
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = WorkspaceId::from_uuid(ws_id);
    let _ = ThreadId::new_v4();
}

#[tokio::test]
async fn vex_regressions_outcome_redaction_race_transport_and_parent_perms() {
    let dir = short_temp_dir("s28-vex");
    let repo_dir = dir.join("repo");
    init_git_repo(&repo_dir);

    // Custom 0750 parent directory must NOT be chmodded to 0700 on save.
    let custom_cfg_dir = dir.join("custom-0750");
    fs::create_dir_all(&custom_cfg_dir).unwrap();
    fs::set_permissions(&custom_cfg_dir, fs::Permissions::from_mode(0o750)).unwrap();
    let cfg_path = custom_cfg_dir.join("user.toml");

    let secret_tok = "vex-secret-token-778899";
    let err_shim = dir.join("err-claude");
    write_executable(
        &err_shim,
        &format!(
            "#!/bin/sh\ncat >/dev/null\nprintf '{{\"type\":\"error\",\"is_error\":true,\"message\":\"boom {secret_tok}\"}}\\n'\n"
        ),
    );

    let host_id = Uuid::now_v7();
    let ws_id = Uuid::now_v7();
    let proj_id = Uuid::now_v7();
    let bot_a_id = Uuid::now_v7();
    let bot_b_id = Uuid::now_v7();

    let toml_text = format!(
        r#"
schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "soma-vex"
key_file = "keys/host.key"
listen_unix = "run/somad.sock"

[worktrees]
root_dir = "worktrees"
cleanup = "always"

[bots.alpha]
id = "{bot_a_id}"
contact = "public"
tier_ceiling = "act"

[bots.alpha.harness]
kind = "claude_code"
bin = "{err_shim}"
acp_bin = "/opt/unused-acp"
env = {{ WORK_API_TOKEN = "{secret_tok}" }}

[workspaces.ws]
id = "{ws_id}"
display_name = "WS"

[projects.proj]
id = "{proj_id}"
workspace = "ws"
key_prefix = "PRJ"
name = "Proj"

[[projects.proj.resources]]
kind = "git_repo"
label = "repo"
locator = "{repo_dir}"
"#,
        err_shim = err_shim.display(),
        repo_dir = repo_dir.display(),
    );

    fs::write(&cfg_path, &toml_text).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    let raw = parse_config(&toml_text).expect("parse config");

    // Finding 4: transport-aware effective_command and fingerprint ignore unused acp_bin for claude_code.
    let mut prof1 = resolve_bot_harness_profile(&raw, "alpha");
    assert_eq!(
        prof1.effective_command().as_deref(),
        Some(err_shim.to_string_lossy().as_ref())
    );
    let fp1 = compute_provider_fingerprint(HarnessKind::ClaudeCode, &prof1);
    prof1.bin = Some(PathBuf::from("/opt/claude-second"));
    let fp2 = compute_provider_fingerprint(HarnessKind::ClaudeCode, &prof1);
    assert_ne!(
        fp1, fp2,
        "changing claude_code bin must change provider_fingerprint"
    );

    let node = SomadNode::open_with_config_path(
        raw.clone(),
        &dir,
        cfg_path.clone(),
        dir.clone(),
        None,
        Duration::from_millis(10),
    )
    .expect("open node");
    let ctx = owner_ctx(&node).await;

    // Finding 4 over Synapse GetBotHarnessConfig.
    let (get_resp, _) = dispatch(
        &node,
        &ctx,
        SomadRequest::GetBotHarnessConfig {
            bot_id: BotId::from_uuid(bot_a_id),
            scope: synapse::somad::BotHarnessScope::MainChat,
            profile_id: None,
        },
    )
    .await
    .expect("get alpha config");
    match get_resp {
        SomadResponse::BotHarnessConfig { config } => {
            assert_eq!(
                config.effective_provider.command.as_deref(),
                Some(err_shim.to_string_lossy().as_ref())
            );
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Finding 1: unsuccessful JSONL Ok(outcome) must redact env secret in RunLog, Activity, and WAL.
    let issue_id =
        create_issue_for_project(&node, &ctx, ProjectId::from_uuid(proj_id), "Err").await;
    let (run_resp, _) = dispatch(
        &node,
        &ctx,
        SomadRequest::StartRun {
            command_id: CommandId::new_v7(),
            issue_id,
            bot_id: BotId::from_uuid(bot_a_id),
        },
    )
    .await
    .expect("start err run");
    let run_id = match run_resp {
        SomadResponse::Run { run } => run.run_id,
        other => panic!("unexpected: {other:?}"),
    };
    let done = wait_for_run_terminal(&node, run_id).await;
    assert_eq!(done.state, RunState::Failed);

    let stderr_joined = {
        let store = node.store.read().await;
        store
            .state()
            .run_logs
            .get(&run_id)
            .map(|b| {
                b.lines
                    .iter()
                    .map(|l| l.text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    };
    assert!(!stderr_joined.contains(secret_tok), "RunLog leaked secret");
    assert!(stderr_joined.contains("[REDACTED]"));

    // Finding 3: unsuccessful non-cancelled chat outcome with zero deltas records redacted harness.turn.failed.
    let (chat_opt, _) = dispatch(
        &node,
        &ctx,
        SomadRequest::ResolveProjectChat {
            project_id: ProjectId::from_uuid(proj_id),
        },
    )
    .await
    .expect("resolve project chat");
    if let SomadResponse::ProjectChat {
        binding: Some(binding),
        ..
    } = chat_opt
    {
        dispatch(
            &node,
            &ctx,
            SomadRequest::SendChatMessage {
                command_id: CommandId::new_v7(),
                thread_id: binding.thread_id,
                text: "trigger error".to_owned(),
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
        .expect("send chat message");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let found = {
                let store = node.store.read().await;
                store
                    .query_activity(None, 200)
                    .into_iter()
                    .any(|e| e.action == "harness.turn.failed")
            };
            if found {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected harness.turn.failed activity entry for JSONL error outcome"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    } else {
        panic!("expected ProjectChat binding");
    }

    let (act, _) = dispatch(
        &node,
        &ctx,
        SomadRequest::QueryActivity {
            after: None,
            limit: 200,
            include_full: true,
        },
    )
    .await
    .unwrap();
    let act_json = serde_json::to_string(&act).unwrap();
    assert!(
        !act_json.contains(secret_tok),
        "QueryActivity leaked secret"
    );
    let wal_text = fs::read_to_string(dir.join("events.wal.jsonl")).unwrap_or_default();
    assert!(!wal_text.contains(secret_tok), "WAL leaked secret");

    // Finding 5: Set on custom user.toml preserves parent 0750 while writing file as 0600.
    dispatch(
        &node,
        &ctx,
        SomadRequest::SetBotHarnessConfig {
            command_id: CommandId::new_v7(),
            bot_id: BotId::from_uuid(bot_a_id),
            scope: synapse::somad::BotHarnessScope::MainChat,
            profile_id: None,
            clear_override: false,
            expected_policy_generation: None,
            profile: None,
            clear_profile: false,
            harness: None,
            clear_harness: false,
            provider: Some(BotProviderOverride {
                command: Some("/bin/true".to_owned()),
                args: Some(vec!["--check".to_owned()]),
                env: BTreeMap::new(),
                model: None,
                clear_model: false,
            }),
        },
    )
    .await
    .expect("set custom user.toml override");
    let parent_mode = fs::metadata(&custom_cfg_dir).unwrap().permissions().mode() & 0o777;
    let file_mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        parent_mode, 0o750,
        "parent directory permissions must be preserved"
    );
    assert_eq!(file_mode, 0o600, "config file must remain mode 0600");

    // Finding 2: queued Set for bot A across a reload replacing A with B under the same slug fails closed (NotFound).
    let mut swapped = node.live_config.read().await.clone();
    swapped.bots.get_mut("alpha").unwrap().id = bot_b_id;
    let guard = node.policy_reload_lock.lock().await;
    let node_for_set = Arc::clone(&node);
    let ctx_for_set = ctx.clone();
    let set_task = tokio::spawn(async move {
        dispatch(
            &node_for_set,
            &ctx_for_set,
            SomadRequest::SetBotHarnessConfig {
                command_id: CommandId::new_v7(),
                bot_id: BotId::from_uuid(bot_a_id),
                scope: synapse::somad::BotHarnessScope::MainChat,
                profile_id: None,
                clear_override: false,
                expected_policy_generation: None,
                profile: None,
                clear_profile: false,
                harness: None,
                clear_harness: false,
                provider: Some(BotProviderOverride {
                    command: Some("/bin/false".to_owned()),
                    args: None,
                    env: BTreeMap::new(),
                    model: None,
                    clear_model: false,
                }),
            },
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let new_gen = {
        let mut eg = node.epoch_store.lock().await;
        eg.bump().unwrap()
    };
    let new_policy = Arc::new(
        somad::authz::CompiledPolicy::compile(&swapped, node.owner.as_ref(), new_gen).unwrap(),
    );
    *node.live_config.write().await = swapped;
    *node.policy.write().await = new_policy;
    drop(guard);

    let err = set_task
        .await
        .expect("join set task")
        .expect_err("Set for replaced bot A must fail closed");
    assert_eq!(err.code, ErrorCode::NotFound);
    let after_swap_cmd = node
        .live_config
        .read()
        .await
        .bots
        .get("alpha")
        .unwrap()
        .provider
        .as_ref()
        .and_then(|p| p.command.clone());
    assert_eq!(after_swap_cmd.as_deref(), Some("/bin/true"));

    // Restart persistence round-trip from custom 0600 TOML.
    let reloaded = load_config(&cfg_path).expect("reload custom user.toml");
    let _reopened = SomadNode::open_with_config_path(
        reloaded.clone(),
        &dir,
        cfg_path.clone(),
        dir.clone(),
        None,
        Duration::from_millis(10),
    )
    .expect("reopen node after restart");
    assert_eq!(
        resolve_bot_harness_profile(&reloaded, "alpha")
            .effective_command()
            .as_deref(),
        Some("/bin/true")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tool_activity_redacts_provider_env_secrets_in_run_log_and_wal() {
    let dir = short_temp_dir("s28-tool-redact");
    let repo_dir = dir.join("repo");
    init_git_repo(&repo_dir);

    let secret_tok = "vex-tool-secret-445566";
    let acp_shim = dir.join("acp-tool-opencode");
    write_executable(
        &acp_shim,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1}}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"acp-s1"}}}}'
      ;;
    *'"method":"session/prompt"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"tool_call","toolCallId":"tc-1","title":"run {secret_tok}","kind":"execute","status":"completed"}}}}}}'
      printf '%s\n' '{{"jsonrpc":"2.0","id":3,"result":{{"stopReason":"end_turn"}}}}'
      exit 0
      ;;
  esac
done
"#
        ),
    );

    let jsonl_shim = dir.join("jsonl-tool-claude");
    write_executable(
        &jsonl_shim,
        &format!(
            "#!/bin/sh\ncat >/dev/null\nprintf '{{\"type\":\"tool_call_update\",\"toolCallId\":\"tc-2\",\"kind\":\"execute\",\"title\":\"exec\",\"status\":\"failed {secret_tok}\"}}\\n'\nprintf '{{\"type\":\"error\",\"is_error\":true,\"message\":\"plain failure\"}}\\n'\n"
        ),
    );

    let host_id = Uuid::now_v7();
    let ws_id = Uuid::now_v7();
    let proj_id = Uuid::now_v7();
    let acp_bot_id = Uuid::now_v7();
    let jsonl_bot_id = Uuid::now_v7();

    let toml_text = format!(
        r#"
schema_version = 1
mode = "personal"

[host]
id = "{host_id}"
name = "soma-tool"
key_file = "keys/host.key"
listen_unix = "run/somad.sock"

[worktrees]
root_dir = "worktrees"
cleanup = "always"

[bots.acp-bot]
id = "{acp_bot_id}"
contact = "public"
tier_ceiling = "act"

[bots.acp-bot.harness]
kind = "opencode"
transport = "acp"
acp_bin = "{acp_shim}"
env = {{ WORK_API_TOKEN = "{secret_tok}" }}

[bots.jsonl-bot]
id = "{jsonl_bot_id}"
contact = "public"
tier_ceiling = "act"

[bots.jsonl-bot.harness]
kind = "claude_code"
bin = "{jsonl_shim}"
env = {{ WORK_API_TOKEN = "{secret_tok}" }}

[workspaces.ws]
id = "{ws_id}"
display_name = "WS"

[projects.proj]
id = "{proj_id}"
workspace = "ws"
key_prefix = "PRJ"
name = "Proj"

[[projects.proj.resources]]
kind = "git_repo"
label = "repo"
locator = "{repo_dir}"
"#,
        acp_shim = acp_shim.display(),
        jsonl_shim = jsonl_shim.display(),
        repo_dir = repo_dir.display(),
    );

    let cfg_path = dir.join("somad.toml");
    fs::write(&cfg_path, &toml_text).unwrap();
    let raw = parse_config(&toml_text).expect("parse config");
    let node = SomadNode::open_with_config_path(
        raw,
        &dir,
        cfg_path,
        dir.clone(),
        None,
        Duration::from_millis(10),
    )
    .expect("open node");
    let ctx = owner_ctx(&node).await;

    for (label, bot_id, expected_state) in [
        ("acp-tool", acp_bot_id, RunState::Succeeded),
        ("jsonl-tool", jsonl_bot_id, RunState::Failed),
    ] {
        let issue_id =
            create_issue_for_project(&node, &ctx, ProjectId::from_uuid(proj_id), label).await;
        let (resp, _) = dispatch(
            &node,
            &ctx,
            SomadRequest::StartRun {
                command_id: CommandId::new_v7(),
                issue_id,
                bot_id: BotId::from_uuid(bot_id),
            },
        )
        .await
        .expect("start run");
        let run_id = match resp {
            SomadResponse::Run { run } => run.run_id,
            other => panic!("unexpected: {other:?}"),
        };
        let done = wait_for_run_terminal(&node, run_id).await;
        assert_eq!(done.state, expected_state, "{label} state mismatch");

        let tool_lines = {
            let store = node.store.read().await;
            store
                .state()
                .run_logs
                .get(&run_id)
                .map(|b| {
                    b.lines
                        .iter()
                        .filter(|l| l.stream == "tool")
                        .map(|l| l.text.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        assert!(!tool_lines.is_empty(), "{label} should emit tool log line");
        let joined = tool_lines.join("\n");
        assert!(
            !joined.contains(secret_tok),
            "{label} tool stream leaked secret: {joined}"
        );
        assert!(
            joined.contains("[REDACTED]"),
            "{label} tool stream missing redaction marker: {joined}"
        );
    }

    let wal_text = fs::read_to_string(dir.join("events.wal.jsonl")).unwrap_or_default();
    assert!(
        !wal_text.contains(secret_tok),
        "events.wal.jsonl leaked tool secret"
    );

    let _ = fs::remove_dir_all(&dir);
}
