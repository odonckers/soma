//! Deterministic fixture daemon and Track A protocol/security smoke suite.
//!
//! Two modes:
//! - `--mode smoke` (default): boots an isolated temp-dir `somad` (and managed
//!   `engram` when available unless `--no-engram`), seeds the canonical multi-Profile,
//!   multi-Space dataset, verifies Synapse wire contracts over a live Unix socket plus
//!   multi-actor OBO and `VisibilityRevoked` invariants, prints a PASS/FAIL report, and exits.
//! - `--mode serve`: boots and seeds the same dataset at `--state-dir` / `--socket`,
//!   prints `READY <socket> <state_dir>` to stdout, and serves until SIGINT/SIGTERM.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use somad::authz::{AuthContext, AuthPrincipal, CompiledPolicy, evaluate_effective_vault_scope};
use somad::config::{
    EngramMode, VaultPerm as ConfigVaultPerm, load_config, load_or_create_owner,
    validate_and_expand,
};
use somad::engram_bridge::{
    ManagedEngramSupervisor, generate_managed_engram_toml_for_config_with_state_dir,
    resolve_engram_bin_path,
};
use somad::fs_util::{ensure_private_dir, write_private_atomic};
use somad::server::{ConnectionContext, SomadNode, somad_offered_capabilities};
use somad::store::ApprovalMeta;
use somad::transport::{pre_auth_decoder, write_async_frame};
use synapse::envelopes::RequestEnvelope;
use synapse::framing::{MAX_FRAME_BYTES, MAX_HELLO_BYTES};
use synapse::handshake::{
    ClientAuth, ClientHello, ClientInfo, ServiceKind, WIRE_MAJOR, client_pairing_proof,
    normalize_pairing_code,
};
use synapse::ids::{
    ApprovalId, BotId, CommandId, HostId, IssueId, ItemId, ProjectId, QualifiedAddress, RequestId,
    SquadId, ThreadId, Timestamp, WorkspaceId,
};
use synapse::replay::ResyncReason;
use synapse::somad::{
    ApprovalRecord, ApprovalState, ChatDeliveryMode, HistoryVisibilityMode, IssuePriority,
    PrincipalRef, RoomPrincipalKind, RoomTriggerMode, SlotTargetSection, SomadClientFrame,
    SomadRequest, SomadResponse, SomadServerFrame, SomadSubscribeRequest, SomadSubscriptionTarget,
    SpacePlacementKind,
};
use synapse::visibility::{ConnectionRole, TransportTrust};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use uuid::Uuid;

// Deterministic IDs so Desktop/TUI screenshots and protocol assertions stay reproducible.
const HOST_ID: &str = "01950000-0000-7000-8000-00000000a001";
const OWNER_ID: &str = "01950000-0000-7000-8000-00000000f001";
const MAYA_ID: &str = "01950000-0000-7000-8000-00000000f002";

const PROFILE_WORK_ID: &str = "01950000-0000-7000-8000-000000000101";
const PROFILE_PERSONAL_ID: &str = "01950000-0000-7000-8000-000000000102";
const SPACE_ACME_CORE_ID: &str = "01950000-0000-7000-8000-000000000201";
const SPACE_PLATFORM_OPS_ID: &str = "01950000-0000-7000-8000-000000000202";
const SPACE_HOME_LAB_ID: &str = "01950000-0000-7000-8000-000000000203";

const BOT_CLARA_ID: &str = "01950000-0000-7000-8000-000000000011";
const BOT_KIT_ID: &str = "01950000-0000-7000-8000-000000000012";
const BOT_VEX_ID: &str = "01950000-0000-7000-8000-000000000013";
const BOT_HEARTH_ID: &str = "01950000-0000-7000-8000-000000000014";

const WORKSPACE_ACME_ID: &str = "01950000-0000-7000-8000-00000000b001";
const PROJECT_ACME_CORE_ID: &str = "01950000-0000-7000-8000-00000000c001";
const SQUAD_SOMA_CORE_ID: &str = "01950000-0000-7000-8000-00000000d001";

const APPROVAL_STAGING_ID: &str = "01950000-0000-7000-8000-00000000aa01";

const FIXTURE_TOML: &str = r#"
schema_version = 1
mode = "standard"

[host]
id = "01950000-0000-7000-8000-00000000a001"
name = "soma-fixture"
key_file = "keys/host.key"
listen_unix = "run/somad.sock"

[worktrees]
root_dir = "worktrees"
cleanup = "always"

[principals.owner]
id = "01950000-0000-7000-8000-00000000f001"
kind = "human"
display_name = "Owen"

[principals.maya]
id = "01950000-0000-7000-8000-00000000f002"
kind = "human"
display_name = "Maya"

[circles.owner]
members = ["human:owner"]

[circles.household]
members = ["human:owner", "human:maya"]

[circles.team]
members = ["human:owner", "bot:clara", "bot:kit", "bot:vex"]

[profiles.work]
id = "01950000-0000-7000-8000-000000000101"
display_name = "Work"
cue = "WK"
accent_token = "blue"
allowed_hosts = ["01950000-0000-7000-8000-00000000a001", "01950000-0000-7000-8000-00000000e001"]
allowed_vaults = ["vault:acme-docs"]
layout_writers = ["bot:clara"]

[profiles.work.vault_ceiling]
"vault:acme-docs" = ["read", "write"]

[[profiles.work.spaces]]
id = "01950000-0000-7000-8000-000000000201"
name = "Acme Core"
cue = "AC"
accent_token = "blue"
sort_order = 10

[[profiles.work.spaces]]
id = "01950000-0000-7000-8000-000000000202"
name = "Platform Ops"
cue = "PO"
accent_token = "amber"
sort_order = 20

[profiles.personal]
id = "01950000-0000-7000-8000-000000000102"
display_name = "Personal"
cue = "PR"
accent_token = "green"
allowed_hosts = ["01950000-0000-7000-8000-00000000a001"]

[[profiles.personal.spaces]]
id = "01950000-0000-7000-8000-000000000203"
name = "Home Lab"
cue = "HL"
accent_token = "green"
sort_order = 10

[bots.clara]
id = "01950000-0000-7000-8000-000000000011"
display_name = "Clara"
contact = "public"
tier_ceiling = "act"
bot_role = "lead"
direct_chat_allowed = true
intake_policy = "triage_only"
harness = "antigravity"

[bots.clara.policy]
lateral = ["bot:kit", "bot:vex"]
approvers = ["circle:owner"]

[bots.clara.vaults]
"vault:acme-docs" = ["read", "write"]

[bots.kit]
id = "01950000-0000-7000-8000-000000000012"
display_name = "Kit"
contact = "public"
tier_ceiling = "act"
bot_role = "worker"
direct_chat_allowed = true

[bots.kit.concurrency]
max_waiting = 1
max_in_progress = 1

[bots.kit.policy]
approvers = ["circle:owner"]

[bots.vex]
id = "01950000-0000-7000-8000-000000000013"
display_name = "Vex"
contact = "public"
tier_ceiling = "act"
bot_role = "worker"
direct_chat_allowed = false

[bots.vex.concurrency]
max_waiting = 2
max_in_progress = 1

[bots.hearth]
id = "01950000-0000-7000-8000-000000000014"
display_name = "Hearth"
contact = "public"
tier_ceiling = "act"
bot_role = "worker"
direct_chat_allowed = true

[bots.hearth.policy]
approvers = ["circle:household"]

[bots.shadow]
id = "01950000-0000-7000-8000-000000000016"
display_name = "Shadow"
contact = "private"
tier_ceiling = "act"
bot_role = "worker"
direct_chat_allowed = false

[[grants.bot]]
subjects = ["human:owner"]
targets = ["bot:clara", "bot:kit", "bot:vex", "bot:hearth"]
tier = "act"

[[grants.bot]]
subjects = ["human:maya"]
targets = ["bot:hearth"]
tier = "chat"

[[grants.bot]]
subjects = ["bot:clara"]
targets = ["bot:kit", "bot:vex"]
tier = "observe"

[[grants.vault]]
subjects = ["human:owner"]
vaults = ["vault:acme-docs"]
perms = ["read"]

[[grants.vault]]
subjects = ["human:owner"]
vaults = ["vault:personal-notes", "vault:ops-secrets"]
perms = ["read", "write"]

[[grants.vault]]
subjects = ["bot:clara"]
vaults = ["vault:acme-docs"]
perms = ["read", "write"]

[workspaces.acme]
id = "01950000-0000-7000-8000-00000000b001"
display_name = "Acme"

[workspaces.personal]
id = "01950000-0000-7000-8000-00000000b002"
display_name = "Personal"

[projects.acme-core]
id = "01950000-0000-7000-8000-00000000c001"
workspace = "acme"
key_prefix = "ACME"
name = "Acme Core"

[projects.home-lab]
id = "01950000-0000-7000-8000-00000000c002"
workspace = "personal"
key_prefix = "HOME"
name = "Home Lab"

[squads.soma-core]
id = "01950000-0000-7000-8000-00000000d001"
workspace = "acme"
name = "Soma Core"
mode = "leader"
leader = "clara"
members = ["clara", "kit", "vex"]

[peers.studio-offline]
host_id = "01950000-0000-7000-8000-00000000e001"
daemon_name = "studio-offline"
endpoint = "127.0.0.1:1"
tls_spki_sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
ed25519_pubkey_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
enrollment_id = "01950000-0000-7000-8000-00000000e002"
grant_revision = 1
"#;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Mode {
    Smoke,
    Serve,
}

#[derive(Debug, Parser)]
#[command(
    name = "verify_fixture",
    about = "Deterministic Soma fixture daemon & Track A smoke suite"
)]
struct Cli {
    #[arg(long, value_enum, default_value_t = Mode::Smoke)]
    mode: Mode,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long)]
    socket: Option<PathBuf>,
    #[arg(long)]
    no_engram: bool,
}

struct SeedSummary {
    group_room_thread_id: ThreadId,
    approval_id: ApprovalId,
    issue_in_progress: IssueId,
    issue_waiting: IssueId,
    receipt_id: Uuid,
}

struct TempDirGuard(Option<PathBuf>);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn uuid(raw: &str) -> Uuid {
    Uuid::parse_str(raw).expect("valid deterministic uuid")
}

fn owner_ctx(node: &SomadNode) -> ConnectionContext {
    let owner_id = node
        .owner
        .as_ref()
        .map_or_else(|| node.config.principals["owner"].id, |o| o.owner_id);
    ConnectionContext {
        trust: TransportTrust::LocalUnixOwner,
        role: ConnectionRole::Operator,
        principal_id: "owner".to_owned(),
        principal_uuid: owner_id,
        scoped_bot: None,
        delegators: Vec::new(),
        capabilities: somad_offered_capabilities(),
    }
}

fn maya_ctx(node: &SomadNode) -> ConnectionContext {
    let maya_id = node.config.principals["maya"].id;
    ConnectionContext {
        trust: TransportTrust::PairedTls,
        role: ConnectionRole::Observer,
        principal_id: "maya".to_owned(),
        principal_uuid: maya_id,
        scoped_bot: None,
        delegators: Vec::new(),
        capabilities: somad_offered_capabilities(),
    }
}

#[allow(clippy::too_many_lines)]
async fn seed_fixture(
    node: &Arc<SomadNode>,
) -> Result<SeedSummary, Box<dyn std::error::Error + Send + Sync>> {
    let ctx = owner_ctx(node);
    let host_id = HostId(uuid(HOST_ID));
    let work_profile_id = uuid(PROFILE_WORK_ID);
    let personal_profile_id = uuid(PROFILE_PERSONAL_ID);
    let space_acme_core = uuid(SPACE_ACME_CORE_ID);
    let space_platform_ops = uuid(SPACE_PLATFORM_OPS_ID);
    let space_home_lab = uuid(SPACE_HOME_LAB_ID);
    let clara = BotId(uuid(BOT_CLARA_ID));
    let kit = BotId(uuid(BOT_KIT_ID));
    let vex = BotId(uuid(BOT_VEX_ID));
    let hearth = BotId(uuid(BOT_HEARTH_ID));
    let ws_acme = WorkspaceId(uuid(WORKSPACE_ACME_ID));
    let project_acme_core = ProjectId(uuid(PROJECT_ACME_CORE_ID));
    let squad_soma_core = SquadId(uuid(SQUAD_SOMA_CORE_ID));

    let mut req_seq = 1_u64;
    let mut call = |req: SomadRequest| {
        let node = Arc::clone(node);
        let ctx = ctx.clone();
        let rid = RequestId(req_seq);
        req_seq += 1;
        async move {
            node.handle_request(&ctx, rid, req)
                .await
                .map(|(resp, _)| resp)
                .map_err(|err| format!("{:?}: {}", err.code, err.message))
        }
    };

    // Fetch current layout revision for Work profile.
    let work_rev = match call(SomadRequest::GetProfile {
        profile_id: work_profile_id,
    })
    .await?
    {
        SomadResponse::Profile { profile, .. } => profile.layout_revision,
        other => return Err(format!("unexpected GetProfile response: {other:?}").into()),
    };

    // Pin active-Profile Favorites (`Bot@node`).
    let work_rev = match call(SomadRequest::PinFavoriteBot {
        command_id: CommandId::new_v4(),
        profile_id: work_profile_id,
        target_host_id: host_id,
        bot_id: clara,
        sort_order: 10,
        expected_layout_revision: work_rev,
    })
    .await?
    {
        SomadResponse::LayoutUpdated {
            layout_revision, ..
        }
        | SomadResponse::Favorites {
            layout_revision, ..
        } => layout_revision,
        other => return Err(format!("unexpected PinFavoriteBot(clara): {other:?}").into()),
    };
    let work_rev = match call(SomadRequest::PinFavoriteBot {
        command_id: CommandId::new_v4(),
        profile_id: work_profile_id,
        target_host_id: host_id,
        bot_id: hearth,
        sort_order: 20,
        expected_layout_revision: work_rev,
    })
    .await?
    {
        SomadResponse::LayoutUpdated {
            layout_revision, ..
        }
        | SomadResponse::Favorites {
            layout_revision, ..
        } => layout_revision,
        other => return Err(format!("unexpected PinFavoriteBot(hearth): {other:?}").into()),
    };

    // Place Team Folder (Lead Clara pinned first + Kit, Vex) and standalone Hearth in Work / Acme Core.
    let work_rev = match call(SomadRequest::ReorderTeamFolder {
        command_id: CommandId::new_v4(),
        profile_id: work_profile_id,
        space_id: space_acme_core,
        target_host_id: host_id,
        squad_id: squad_soma_core,
        member_bot_ids: vec![clara, kit, vex],
        collapsed_default: Some(false),
        expected_layout_revision: work_rev,
    })
    .await?
    {
        SomadResponse::LayoutUpdated {
            layout_revision, ..
        }
        | SomadResponse::Spaces {
            layout_revision, ..
        } => layout_revision,
        SomadResponse::Profile { profile, .. } => profile.layout_revision,
        _ => work_rev + 1,
    };
    let _ = call(SomadRequest::PlaceBot {
        command_id: CommandId::new_v4(),
        profile_id: work_profile_id,
        space_id: space_platform_ops,
        target_host_id: host_id,
        bot_id: hearth,
        placement: SpacePlacementKind::Standalone,
        sort_order: 10,
        collapsed_default: None,
        expected_layout_revision: work_rev,
    })
    .await;

    // Place Hearth in Personal / Home Lab.
    if let Ok(SomadResponse::Profile { profile, .. }) = call(SomadRequest::GetProfile {
        profile_id: personal_profile_id,
    })
    .await
    {
        let _ = call(SomadRequest::PlaceBot {
            command_id: CommandId::new_v4(),
            profile_id: personal_profile_id,
            space_id: space_home_lab,
            target_host_id: host_id,
            bot_id: hearth,
            placement: SpacePlacementKind::Standalone,
            sort_order: 10,
            collapsed_default: None,
            expected_layout_revision: profile.layout_revision,
        })
        .await;
    }

    // Seed tasks and assign them into concurrency slots.
    let issue_in_progress = match call(SomadRequest::CreateIssue {
        command_id: CommandId::new_v4(),
        project_id: project_acme_core,
        title: "Ship Workspace-7 verification harness".to_owned(),
        description: "Deterministic Track A + Track B proof loop.".to_owned(),
        priority: IssuePriority::High,
        parent_id: None,
        stage: None,
        labels: vec!["verification".to_owned(), "fixture".to_owned()],
        human_assignees: Vec::new(),
        bot_assignee: Some(kit),
    })
    .await?
    {
        SomadResponse::Issue { issue } => issue.issue_id,
        other => return Err(format!("unexpected CreateIssue(1): {other:?}").into()),
    };

    let issue_waiting = match call(SomadRequest::CreateIssue {
        command_id: CommandId::new_v4(),
        project_id: project_acme_core,
        title: "Audit Synapse replay boundaries".to_owned(),
        description: "Confirm VisibilityRevoked emits on room member removal.".to_owned(),
        priority: IssuePriority::Medium,
        parent_id: None,
        stage: None,
        labels: vec!["security".to_owned(), "fixture".to_owned()],
        human_assignees: Vec::new(),
        bot_assignee: Some(vex),
    })
    .await?
    {
        SomadResponse::Issue { issue } => issue.issue_id,
        other => return Err(format!("unexpected CreateIssue(2): {other:?}").into()),
    };

    let _ = call(SomadRequest::CreateIssue {
        command_id: CommandId::new_v4(),
        project_id: project_acme_core,
        title: "Triage Desktop showcase gallery".to_owned(),
        description: "Follow-up once Clara's --showcase flag lands.".to_owned(),
        priority: IssuePriority::Low,
        parent_id: None,
        stage: None,
        labels: vec!["ui".to_owned(), "fixture".to_owned()],
        human_assignees: Vec::new(),
        bot_assignee: Some(clara),
    })
    .await?;

    call(SomadRequest::AssignTaskToSlot {
        command_id: CommandId::new_v4(),
        profile_id: work_profile_id,
        target_host_id: host_id,
        issue_id: issue_in_progress,
        target_bot_id: Some(kit),
        squad_id: Some(squad_soma_core),
        target_section: SlotTargetSection::Waiting,
        expected_capacity_revision: Some(0),
        expected_intake_revision: None,
    })
    .await?;

    call(SomadRequest::AssignTaskToSlot {
        command_id: CommandId::new_v4(),
        profile_id: work_profile_id,
        target_host_id: host_id,
        issue_id: issue_waiting,
        target_bot_id: Some(vex),
        squad_id: Some(squad_soma_core),
        target_section: SlotTargetSection::Waiting,
        expected_capacity_revision: Some(0),
        expected_intake_revision: None,
    })
    .await?;

    // Seed an inline routing receipt from Lead Clara -> Kit.
    let receipt_id = match call(SomadRequest::RouteMainChatInput {
        command_id: CommandId::new_v4(),
        profile_id: work_profile_id,
        lead_bot_id: clara,
        message_id: ItemId::new_v4(),
        text: "Route verification harness smoke check to Kit".to_owned(),
        project_id: Some(project_acme_core),
        target_bot_id: Some(kit),
        expected_routing_revision: 0,
    })
    .await?
    {
        SomadResponse::RoutingReceipt { receipt, .. } => receipt.receipt_id,
        other => return Err(format!("unexpected RouteMainChatInput: {other:?}").into()),
    };

    // Seed a pending approval in Inbox.
    let approval_id = ApprovalId(uuid(APPROVAL_STAGING_ID));
    let approval = ApprovalRecord {
        approval_id,
        requester: QualifiedAddress::parse("kit@soma-fixture")?,
        host_id,
        requested_action: "exec_tool:deploy_staging_fixture".to_owned(),
        scope: "project:acme-core".to_owned(),
        consequences: "Runs isolated staging smoke suite against fixture node.".to_owned(),
        state: ApprovalState::Pending,
        revision: 1,
        expires_at: Timestamp::parse("2028-01-01T00:00:00Z")?,
    };
    let meta = ApprovalMeta {
        target_bot_slug: "kit".to_owned(),
        payload_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .to_owned(),
        policy_generation: 1,
        required_approver_circles: vec!["owner".to_owned()],
        held_run: None,
        approved_by: None,
        approved_at: None,
        thread_id: None,
        bound_roster_revision: None,
        initiator_principal_id: Some(uuid(BOT_KIT_ID)),
        require_distinct_approver: false,
    };
    {
        let mut store = node.store.write().await;
        let _ = store
            .create_approval(approval, meta)
            .map_err(|e| format!("create_approval failed: {e:?}"))?;
    }

    // Seed a multi-human + bot GroupRoom with an initial message.
    let (group_room_thread_id, roster_rev, settings_rev) =
        match call(SomadRequest::CreateGroupRoom {
            command_id: CommandId::new_v4(),
            title: "Pairing Session — Fixture".to_owned(),
            workspace_id: Some(ws_acme),
            project_id: Some(project_acme_core),
            human_members: vec![
                PrincipalRef {
                    host_id,
                    kind: RoomPrincipalKind::Human,
                    id: uuid(OWNER_ID),
                    slug: "owner".to_owned(),
                },
                PrincipalRef {
                    host_id,
                    kind: RoomPrincipalKind::Human,
                    id: uuid(MAYA_ID),
                    slug: "maya".to_owned(),
                },
            ],
            bot_participants: vec![hearth],
            trigger_mode: RoomTriggerMode::MentionOnly,
            lead_bot_id: Some(hearth),
            history_visibility: HistoryVisibilityMode::FromJoin,
            require_distinct_approver: false,
        })
        .await?
        {
            SomadResponse::GroupRoom { session, roster } => (
                session.thread_id,
                roster.roster_revision,
                roster.settings_revision,
            ),
            other => return Err(format!("unexpected CreateGroupRoom: {other:?}").into()),
        };

    let _ = call(SomadRequest::SendChatMessage {
        command_id: CommandId::new_v4(),
        thread_id: group_room_thread_id,
        text: "Fixture room ready — @hearth confirm pairing status.".to_owned(),
        mentions: Vec::new(),
        reply_to_turn_id: None,
        delivery_mode: ChatDeliveryMode::Queue,
        target_turn_id: None,
        human_only: true,
        expected_roster_revision: Some(roster_rev),
        expected_settings_revision: Some(settings_rev),
    })
    .await?;

    // Enroll an offline peer so `GetCatalog { include_offline: true }` returns an `[OFFLINE]` peer marker.
    let _ = node
        .peers
        .enroll(
            "studio-offline".to_owned(),
            uuid("01950000-0000-7000-8000-00000000e001"),
            "studio-offline".to_owned(),
            "127.0.0.1:1".to_owned(),
            "1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
            "2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
        )
        .await?;

    Ok(SeedSummary {
        group_room_thread_id,
        approval_id,
        issue_in_progress,
        issue_waiting,
        receipt_id,
    })
}

async fn send_rpc(
    stream: &mut UnixStream,
    decoder: &mut synapse::framing::FrameDecoder,
    req_id: u64,
    body: SomadRequest,
) -> Result<SomadResponse, Box<dyn std::error::Error + Send + Sync>> {
    let frame = SomadClientFrame::Request(RequestEnvelope {
        id: RequestId(req_id),
        body,
    });
    write_async_frame(stream, &frame, MAX_FRAME_BYTES).await?;
    let mut buf = [0u8; 8192];
    let reply = loop {
        if let Some(frame) = decoder.try_next::<SomadServerFrame>()? {
            break frame;
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err("daemon closed Unix socket unexpectedly".into());
        }
        decoder.push(&buf[..n])?;
    };
    match reply {
        SomadServerFrame::Response(env) => Ok(env.body),
        SomadServerFrame::Error(err) => {
            Err(format!("rpc error {:?}: {}", err.code, err.message).into())
        }
        other => Err(format!("unexpected server frame: {other:?}").into()),
    }
}

async fn wait_for_socket(
    socket: &Path,
) -> Result<UnixStream, Box<dyn std::error::Error + Send + Sync>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match UnixStream::connect(socket).await {
            Ok(s) => return Ok(s),
            Err(err) if tokio::time::Instant::now() < deadline => {
                let _ = err;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => {
                return Err(format!("timed out connecting to {}: {err}", socket.display()).into());
            }
        }
    }
}

fn record_check(
    results: &mut Vec<(&'static str, bool, String)>,
    name: &'static str,
    ok: bool,
    detail: String,
) {
    let tag = if ok { "PASS" } else { "FAIL" };
    println!("[{tag}] {name} — {detail}");
    results.push((name, ok, detail));
}

#[allow(clippy::too_many_lines)]
async fn run_smoke_checks(
    socket: &Path,
    node: &Arc<SomadNode>,
    seed: &SeedSummary,
    expect_engram: bool,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let mut results: Vec<(&'static str, bool, String)> = Vec::new();
    let mut stream = wait_for_socket(socket).await?;
    let hello = SomadClientFrame::Hello(ClientHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Somad,
        client: ClientInfo {
            name: "verify-fixture".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        requested_capabilities: somad_offered_capabilities(),
        auth: None,
    });
    write_async_frame(&mut stream, &hello, MAX_HELLO_BYTES).await?;
    let mut decoder = pre_auth_decoder();
    let mut buf = [0u8; 4096];
    let server_hello = loop {
        if let Some(frame) = decoder.try_next::<SomadServerFrame>()? {
            break frame;
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err("daemon closed connection before ServerHello".into());
        }
        decoder.push(&buf[..n])?;
    };
    decoder.set_max_len(MAX_FRAME_BYTES);
    let handshake_ok =
        matches!(server_hello, SomadServerFrame::Hello(ref h) if h.wire_version == WIRE_MAJOR);
    record_check(
        &mut results,
        "wire_handshake",
        handshake_ok,
        format!("WIRE_MAJOR={WIRE_MAJOR}"),
    );

    let host_id = HostId(uuid(HOST_ID));
    let work_profile_id = uuid(PROFILE_WORK_ID);
    let ws_acme = WorkspaceId(uuid(WORKSPACE_ACME_ID));
    let kit = BotId(uuid(BOT_KIT_ID));
    let vex = BotId(uuid(BOT_VEX_ID));
    let squad_soma_core = SquadId(uuid(SQUAD_SOMA_CORE_ID));

    // 1. Profiles & Spaces
    let profiles_resp = send_rpc(&mut stream, &mut decoder, 1, SomadRequest::ListProfiles).await?;
    let (profiles_ok, profiles_detail) = match profiles_resp {
        SomadResponse::Profiles { profiles, .. } => {
            let names: Vec<_> = profiles
                .iter()
                .map(|p| format!("{}({})", p.display_name, p.cue))
                .collect();
            let has_both = profiles
                .iter()
                .any(|p| p.display_name == "Work" && p.cue == "WK")
                && profiles
                    .iter()
                    .any(|p| p.display_name == "Personal" && p.cue == "PR");
            (has_both, names.join(", "))
        }
        other => (false, format!("{other:?}")),
    };
    record_check(
        &mut results,
        "profiles_two_with_cues",
        profiles_ok,
        profiles_detail,
    );

    let spaces_resp = send_rpc(
        &mut stream,
        &mut decoder,
        2,
        SomadRequest::ListSpaces {
            profile_id: work_profile_id,
        },
    )
    .await?;
    let (spaces_ok, spaces_detail) = match spaces_resp {
        SomadResponse::Spaces { spaces, .. } => {
            let names: Vec<_> = spaces
                .iter()
                .map(|s| format!("{}({})", s.name, s.cue))
                .collect();
            (spaces.len() >= 2, names.join(", "))
        }
        other => (false, format!("{other:?}")),
    };
    record_check(&mut results, "work_spaces", spaces_ok, spaces_detail);

    // 2. Catalog + offline peer marker
    let cat_resp = send_rpc(
        &mut stream,
        &mut decoder,
        3,
        SomadRequest::GetCatalog {
            profile_id: Some(work_profile_id),
            workspaces_by_host: std::collections::BTreeMap::new(),
            include_offline: true,
        },
    )
    .await?;
    let (cat_ok, cat_detail) = match cat_resp {
        SomadResponse::Catalog { bots, hosts, .. } => {
            let has_core = ["clara", "kit", "vex", "hearth"].iter().all(|slug| {
                bots.iter()
                    .any(|b| b.address.as_str().starts_with(&format!("{slug}@")))
            });
            let has_offline = hosts
                .iter()
                .any(|h| h.daemon_name.as_str() == "studio-offline");
            (
                has_core && has_offline,
                format!(
                    "bots={} hosts={} offline_peer={has_offline}",
                    bots.len(),
                    hosts.len()
                ),
            )
        }
        other => (false, format!("{other:?}")),
    };
    record_check(&mut results, "catalog_and_offline_peer", cat_ok, cat_detail);

    // 3. Favorites
    let fav_resp = send_rpc(
        &mut stream,
        &mut decoder,
        4,
        SomadRequest::ListFavorites {
            profile_id: work_profile_id,
        },
    )
    .await?;
    let (fav_ok, fav_detail) = match fav_resp {
        SomadResponse::Favorites { favorites, .. } => {
            (favorites.len() == 2, format!("pinned={}", favorites.len()))
        }
        other => (false, format!("{other:?}")),
    };
    record_check(&mut results, "active_profile_favorites", fav_ok, fav_detail);

    // 4. Squads (Team Folder)
    let squads_resp = send_rpc(
        &mut stream,
        &mut decoder,
        5,
        SomadRequest::ListSquads {
            workspace_id: ws_acme,
        },
    )
    .await?;
    let (squads_ok, squads_detail) = match squads_resp {
        SomadResponse::Squads { squads } => {
            let ok = squads
                .iter()
                .any(|s| s.squad_id == squad_soma_core && s.name == "Soma Core");
            (ok, format!("count={}", squads.len()))
        }
        other => (false, format!("{other:?}")),
    };
    record_check(&mut results, "team_folder_squad", squads_ok, squads_detail);

    // 5. Tasks in concurrency slots
    let kit_tasks = send_rpc(
        &mut stream,
        &mut decoder,
        6,
        SomadRequest::GetBotAssignedTasks {
            profile_id: work_profile_id,
            target_host_id: host_id,
            bot_id: kit,
        },
    )
    .await?;
    let vex_tasks = send_rpc(
        &mut stream,
        &mut decoder,
        7,
        SomadRequest::GetBotAssignedTasks {
            profile_id: work_profile_id,
            target_host_id: host_id,
            bot_id: vex,
        },
    )
    .await?;
    let (slots_ok, slots_detail) = match (&kit_tasks, &vex_tasks) {
        (
            SomadResponse::BotAssignedTasks { tasks: kt },
            SomadResponse::BotAssignedTasks { tasks: vt },
        ) => {
            let kit_ok = kt
                .in_progress
                .iter()
                .any(|t| t.issue_id == seed.issue_in_progress)
                || kt
                    .waiting
                    .iter()
                    .any(|t| t.issue_id == seed.issue_in_progress)
                || kt
                    .up_next
                    .iter()
                    .any(|t| t.issue_id == seed.issue_in_progress);
            let vex_ok = vt.waiting.iter().any(|t| t.issue_id == seed.issue_waiting)
                || vt
                    .in_progress
                    .iter()
                    .any(|t| t.issue_id == seed.issue_waiting)
                || vt.up_next.iter().any(|t| t.issue_id == seed.issue_waiting);
            (
                kit_ok && vex_ok,
                format!(
                    "kit(ip={} w={} un={}) vex(ip={} w={} un={})",
                    kt.in_progress.len(),
                    kt.waiting.len(),
                    kt.up_next.len(),
                    vt.in_progress.len(),
                    vt.waiting.len(),
                    vt.up_next.len()
                ),
            )
        }
        other => (false, format!("{other:?}")),
    };
    record_check(
        &mut results,
        "tasks_in_concurrency_slots",
        slots_ok,
        slots_detail,
    );

    // 6. Routing receipt
    let receipt_resp = send_rpc(
        &mut stream,
        &mut decoder,
        8,
        SomadRequest::InspectRoutingReceipt {
            profile_id: work_profile_id,
            receipt_id: seed.receipt_id,
        },
    )
    .await?;
    let receipt_ok = matches!(receipt_resp, SomadResponse::RoutingReceipt { ref receipt, .. } if receipt.receipt_id == seed.receipt_id);
    record_check(
        &mut results,
        "inline_routing_receipt",
        receipt_ok,
        format!("receipt_id={}", seed.receipt_id),
    );

    // 7. Pending approval in Inbox
    let approval_resp = send_rpc(
        &mut stream,
        &mut decoder,
        9,
        SomadRequest::GetApproval {
            approval_id: seed.approval_id,
        },
    )
    .await?;
    let approval_ok = matches!(approval_resp, SomadResponse::Approval { ref approval } if approval.state == ApprovalState::Pending);
    record_check(
        &mut results,
        "pending_approval_in_inbox",
        approval_ok,
        format!("approval_id={}", seed.approval_id.0),
    );

    // 8. GroupRoom roster
    let roster_resp = send_rpc(
        &mut stream,
        &mut decoder,
        10,
        SomadRequest::GetRoomRoster {
            thread_id: seed.group_room_thread_id,
        },
    )
    .await?;
    let (roster_ok, roster_rev, roster_detail) = match roster_resp {
        SomadResponse::RoomRoster { roster } => (
            roster.human_members.len() == 2 && roster.bot_participants.len() == 1,
            roster.roster_revision,
            format!(
                "humans={} bots={} rev={}",
                roster.human_members.len(),
                roster.bot_participants.len(),
                roster.roster_revision
            ),
        ),
        other => (false, 0, format!("{other:?}")),
    };
    record_check(&mut results, "seeded_group_room", roster_ok, roster_detail);

    // 9. Multi-actor asymmetric OBO + profile vault ceiling narrowing
    let policy = CompiledPolicy::compile(&node.config, None, 1)?;
    let owner = policy
        .human_principal("owner")
        .ok_or("missing owner principal")?;
    let clara = AuthPrincipal::local_bot(policy.host_id, uuid(BOT_CLARA_ID));
    let owner_only_ctx = AuthContext {
        actor: owner,
        delegators: vec![owner],
        channel_viewers: [owner].into_iter().collect(),
        workspace_id: None,
        profile_id: None,
        peer_ceiling: None,
        hops: 0,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: Vec::new(),
        policy_generation: 1,
    };
    let owner_scoped = evaluate_effective_vault_scope(
        &policy,
        &owner_only_ctx,
        &[
            "vault:acme-docs".to_owned(),
            "vault:ops-secrets".to_owned(),
            "vault:personal-notes".to_owned(),
        ],
    );
    let clara_only_ctx = AuthContext {
        actor: clara,
        delegators: vec![clara],
        channel_viewers: [clara].into_iter().collect(),
        workspace_id: None,
        profile_id: Some(work_profile_id),
        peer_ceiling: None,
        hops: 0,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: Vec::new(),
        policy_generation: 1,
    };
    let clara_scoped =
        evaluate_effective_vault_scope(&policy, &clara_only_ctx, &["vault:acme-docs".to_owned()]);
    let obo_ctx = AuthContext {
        actor: clara,
        delegators: vec![owner],
        channel_viewers: [clara].into_iter().collect(),
        workspace_id: None,
        profile_id: Some(work_profile_id),
        peer_ceiling: None,
        hops: 0,
        worker_depth: 0,
        workers_spawned: 0,
        active_handoff_ancestors: Vec::new(),
        policy_generation: 1,
    };
    let scoped = evaluate_effective_vault_scope(
        &policy,
        &obo_ctx,
        &[
            "vault:acme-docs".to_owned(),
            "vault:ops-secrets".to_owned(),
            "vault:personal-notes".to_owned(),
        ],
    );
    let clara_alone_has_write = clara_scoped
        .get("vault:acme-docs")
        .is_some_and(|p| p.contains(&ConfigVaultPerm::Write));
    let owner_has_ops_write = owner_scoped
        .get("vault:ops-secrets")
        .is_some_and(|p| p.contains(&ConfigVaultPerm::Write));
    let acme_narrowed_by_delegator = scoped.get("vault:acme-docs").is_some_and(|p| {
        p.contains(&ConfigVaultPerm::Read) && !p.contains(&ConfigVaultPerm::Write)
    });
    let obo_ok = clara_alone_has_write
        && owner_has_ops_write
        && acme_narrowed_by_delegator
        && !scoped.contains_key("vault:ops-secrets")
        && !scoped.contains_key("vault:personal-notes");
    record_check(
        &mut results,
        "obo_asymmetric_vault_intersection",
        obo_ok,
        format!(
            "clara_no_delegator_write={clara_alone_has_write} with_owner_delegator_read_only={acme_narrowed_by_delegator} owner_ops_write={owner_has_ops_write} ops_excluded={} personal_excluded={}",
            !scoped.contains_key("vault:ops-secrets"),
            !scoped.contains_key("vault:personal-notes"),
        ),
    );

    // 9b. Live Engram vault RPC check when Engram is enabled.
    if expect_engram {
        let vaults_resp = send_rpc(
            &mut stream,
            &mut decoder,
            12,
            SomadRequest::ListVaults {
                profile_id: Some(work_profile_id),
                workspaces_by_host: std::collections::BTreeMap::new(),
            },
        )
        .await;
        let (engram_ok, engram_detail) = match vaults_resp {
            Ok(SomadResponse::Vaults { vaults, .. }) => {
                let has_acme = vaults.iter().any(|v| v.slug == "acme-docs");
                (
                    has_acme,
                    format!("engram_vaults={} has_acme_docs={has_acme}", vaults.len()),
                )
            }
            Ok(other) => (false, format!("unexpected response: {other:?}")),
            Err(err) => (false, format!("ListVaults failed: {err}")),
        };
        record_check(
            &mut results,
            "engram_live_vault_rpc",
            engram_ok,
            engram_detail,
        );
    }

    // 10. Private bot isolation for Maya
    let maya = maya_ctx(node);
    let shadow_denied = node
        .handle_request(
            &maya,
            RequestId(999),
            SomadRequest::ResolveBot {
                query: "shadow".to_owned(),
            },
        )
        .await
        .is_err();
    record_check(
        &mut results,
        "private_bot_denied_for_maya",
        shadow_denied,
        format!("denied={shadow_denied}"),
    );

    // 11. VisibilityRevoked delivered over Maya's subscribed wire connection + access loss
    let (maya_code, _) = node
        .pairing
        .create_code(
            "maya-verify".to_owned(),
            Some(uuid(MAYA_ID)),
            Some(ConnectionRole::Observer),
        )
        .await;
    let maya_norm =
        normalize_pairing_code(&maya_code).map_err(|e| format!("pairing norm: {e:?}"))?;
    let maya_proof = client_pairing_proof(&maya_norm, &node.tls_identity.cert_sha256)
        .map_err(|e| format!("pairing proof: {e:?}"))?;
    let loopback: std::net::IpAddr = "127.0.0.1".parse()?;
    let (_, maya_token, _, _) = node
        .pairing
        .redeem_proof(
            loopback,
            "maya-verify",
            &maya_proof,
            &node.tls_identity.cert_sha256,
        )
        .await
        .map_err(|e| format!("pairing redeem: {e}"))?;

    let (mut maya_client, maya_server) = tokio::io::duplex(65_536);
    let node_for_maya = Arc::clone(node);
    let maya_task = tokio::spawn(async move {
        node_for_maya
            .serve_paired_tls_stream(maya_server, loopback)
            .await;
    });

    let maya_hello = SomadClientFrame::Hello(ClientHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Somad,
        client: ClientInfo {
            name: "maya-verify".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        requested_capabilities: somad_offered_capabilities(),
        auth: Some(ClientAuth::Bearer { token: maya_token }),
    });
    write_async_frame(&mut maya_client, &maya_hello, MAX_HELLO_BYTES).await?;
    let mut maya_dec = pre_auth_decoder();
    let mut mbuf = [0u8; 8192];
    let _maya_srv_hello = loop {
        if let Some(frame) = maya_dec.try_next::<SomadServerFrame>()? {
            break frame;
        }
        let n = maya_client.read(&mut mbuf).await?;
        if n == 0 {
            return Err("maya connection closed before ServerHello".into());
        }
        maya_dec.push(&mbuf[..n])?;
    };
    maya_dec.set_max_len(MAX_FRAME_BYTES);

    // Subscribe Maya to the seeded GroupRoom thread over the wire.
    let sub_frame = SomadClientFrame::Subscribe(SomadSubscribeRequest {
        id: RequestId(1),
        target: SomadSubscriptionTarget::Thread {
            thread_id: seed.group_room_thread_id,
        },
        after: None,
        initial_credits: 4,
    });
    write_async_frame(&mut maya_client, &sub_frame, MAX_FRAME_BYTES).await?;
    let sub_reply = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(frame) = maya_dec.try_next::<SomadServerFrame>()? {
                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(frame);
            }
            let n = maya_client.read(&mut mbuf).await?;
            if n == 0 {
                return Err("maya connection closed before Snapshot".into());
            }
            maya_dec.push(&mbuf[..n])?;
        }
    })
    .await;
    let maya_subscribed = matches!(
        sub_reply,
        Ok(Ok(
            SomadServerFrame::Subscribed { .. } | SomadServerFrame::Snapshot(_)
        ))
    );

    // Remove Maya from the GroupRoom via the owner's live Unix socket.
    let remove_resp = send_rpc(
        &mut stream,
        &mut decoder,
        11,
        SomadRequest::RemoveRoomMember {
            command_id: CommandId::new_v4(),
            thread_id: seed.group_room_thread_id,
            base_roster_revision: roster_rev,
            principal: PrincipalRef {
                host_id,
                kind: RoomPrincipalKind::Human,
                id: uuid(MAYA_ID),
                slug: "maya".to_owned(),
            },
        },
    )
    .await?;
    let remove_ok = matches!(remove_resp, SomadResponse::RoomRoster { .. });

    // Read the actual VisibilityRevoked ResyncFrame off Maya's wire stream.
    let mut revoked_seen = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !revoked_seen {
        if let Some(frame) = maya_dec.try_next::<SomadServerFrame>()? {
            if matches!(
                frame,
                SomadServerFrame::Resync(ref rf) if rf.reason == ResyncReason::VisibilityRevoked
            ) {
                revoked_seen = true;
            }
            continue;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, maya_client.read(&mut mbuf)).await {
            Ok(Ok(n)) if n > 0 => maya_dec.push(&mbuf[..n])?,
            _ => break,
        }
    }

    // Verify Maya receives Forbidden/NotFound over the wire on subsequent GetRoomRoster.
    let post_revoke_req = SomadClientFrame::Request(RequestEnvelope {
        id: RequestId(2),
        body: SomadRequest::GetRoomRoster {
            thread_id: seed.group_room_thread_id,
        },
    });
    write_async_frame(&mut maya_client, &post_revoke_req, MAX_FRAME_BYTES).await?;
    let maya_denied = matches!(
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(frame) = maya_dec.try_next::<SomadServerFrame>()? {
                    if let SomadServerFrame::Resync(_) = frame {
                        continue;
                    }
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(frame);
                }
                let n = maya_client.read(&mut mbuf).await?;
                if n == 0 {
                    return Err("maya connection closed before GetRoomRoster reply".into());
                }
                maya_dec.push(&mbuf[..n])?;
            }
        })
        .await,
        Ok(Ok(SomadServerFrame::Error(err)))
            if matches!(
                err.code,
                synapse::error::ErrorCode::Forbidden | synapse::error::ErrorCode::NotFound
            )
    );
    maya_task.abort();
    let _ = maya_task.await;

    record_check(
        &mut results,
        "visibility_revoked_on_member_removal",
        maya_subscribed && remove_ok && revoked_seen && maya_denied,
        format!(
            "maya_subscribed={maya_subscribed} removed={remove_ok} wire_revoked={revoked_seen} wire_denied={maya_denied}"
        ),
    );

    let passed = results.iter().filter(|(_, ok, _)| *ok).count();
    let total = results.len();
    println!("Track A smoke summary: {passed}/{total} passed");
    Ok(passed == total)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match Box::pin(run(cli)).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("verify_fixture error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn create_unique_temp_dir() -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    for _ in 0..32 {
        let short_id = &Uuid::new_v4().simple().to_string()[..8];
        let candidate = PathBuf::from(format!("/tmp/sv-{short_id}"));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    Err("failed to allocate unique /tmp/sv-* directory".into())
}

#[allow(clippy::too_many_lines)]
async fn run(cli: Cli) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let (state_dir, _temp_guard) = if let Some(dir) = cli.state_dir {
        (dir, TempDirGuard(None))
    } else {
        let dir = create_unique_temp_dir()?;
        // Only arm cleanup after this process atomically created the directory.
        (dir.clone(), TempDirGuard(Some(dir)))
    };

    let socket_path = cli
        .socket
        .unwrap_or_else(|| state_dir.join("run/somad.sock"));
    if socket_path.as_os_str().len() >= 100 {
        return Err(format!(
            "socket path too long for macOS SUN_LEN ({} bytes >= 100): {}",
            socket_path.as_os_str().len(),
            socket_path.display()
        )
        .into());
    }
    if socket_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "refusing --socket path containing '..' traversal: {}",
            socket_path.display()
        )
        .into());
    }
    if std::fs::symlink_metadata(&socket_path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing path at --socket: {}",
            socket_path.display()
        )
        .into());
    }
    if let Some(parent) = socket_path.parent() {
        let admin_socket = parent.join("somad-admin.sock");
        if std::fs::symlink_metadata(&admin_socket).is_ok() {
            return Err(format!(
                "refusing to overwrite existing admin socket: {}",
                admin_socket.display()
            )
            .into());
        }
    }
    ensure_private_dir(&state_dir)?;
    let canonical_state = std::fs::canonicalize(&state_dir)?;
    if let Some(parent) = socket_path.parent() {
        if parent.exists() {
            let canonical_parent = std::fs::canonicalize(parent)?;
            if !canonical_parent.starts_with(&canonical_state) {
                return Err(format!(
                    "refusing to bind sockets in pre-existing external directory (keep --socket inside --state-dir): {}",
                    canonical_parent.display()
                )
                .into());
            }
            ensure_private_dir(&canonical_parent)?;
        } else if parent.starts_with(&state_dir) {
            ensure_private_dir(parent)?;
        } else {
            return Err(format!(
                "refusing to bind sockets outside --state-dir: {}",
                parent.display()
            )
            .into());
        }
    }

    let cfg_path = state_dir.join("somad.toml");
    let toml_text = FIXTURE_TOML.replace(
        "listen_unix = \"run/somad.sock\"",
        &format!("listen_unix = \"{}\"", socket_path.display()),
    );
    write_private_atomic(&cfg_path, toml_text.as_bytes())?;

    let raw = load_config(&cfg_path)?;
    let owner = (raw.mode == somad::config::DeploymentMode::Personal)
        .then(|| load_or_create_owner(&state_dir))
        .transpose()?;
    let _ = validate_and_expand(&raw, owner.as_ref())?;

    let node = SomadNode::open_with_config_path(
        raw.clone(),
        &state_dir,
        cfg_path,
        state_dir.clone(),
        None,
        Duration::from_secs(1),
    )?;

    let mut engram_guard: Option<ManagedEngramSupervisor> = None;
    let expect_engram = !cli.no_engram && raw.engram.effective_mode() == EngramMode::Managed;
    if expect_engram {
        let engram_sock = state_dir.join("run/engramd.sock");
        let engram_cfg_path = state_dir.join("engram.toml");
        let content = generate_managed_engram_toml_for_config_with_state_dir(
            &raw,
            &node.signing_key.pubkey_sha256_hex(),
            &engram_sock,
            Some(&state_dir),
        );
        write_private_atomic(&engram_cfg_path, content.as_bytes())?;
        let bin = resolve_engram_bin_path(raw.engram.bin_path.as_deref());
        let sup = ManagedEngramSupervisor::spawn(&bin, &engram_cfg_path, &engram_sock)
            .await
            .map_err(|err| {
                format!(
                    "managed engram failed to start (build with `cargo build -p engram` or pass --no-engram): {err}"
                )
            })?;
        engram_guard = Some(sup);
    }

    let seed = seed_fixture(&node).await?;

    let serve_node = Arc::clone(&node);
    let serve_socket = socket_path.clone();
    let server_task =
        tokio::spawn(async move { serve_node.serve(serve_socket, Vec::new(), Vec::new()).await });

    // Ensure listener is accepting before signaling ready or running checks.
    if let Err(err) = wait_for_socket(&socket_path).await {
        server_task.abort();
        let _ = server_task.await;
        if let Some(sup) = engram_guard.take() {
            let _ = sup.shutdown().await;
        }
        return Err(err);
    }

    let result = match cli.mode {
        Mode::Smoke => {
            let ok = Box::pin(run_smoke_checks(&socket_path, &node, &seed, expect_engram)).await?;
            server_task.abort();
            let _ = server_task.await;
            Ok(ok)
        }
        Mode::Serve => {
            println!("READY {} {}", socket_path.display(), state_dir.display());
            let _ = std::io::stdout().flush();
            let mut server_task = server_task;
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let server_err = tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    server_task.abort();
                    let _ = server_task.await;
                    None
                }
                _ = sigterm.recv() => {
                    server_task.abort();
                    let _ = server_task.await;
                    None
                }
                res = &mut server_task => {
                    match res {
                        Ok(Err(err)) => Some(format!("fixture server exited with error: {err}")),
                        _ => None,
                    }
                }
            };
            if let Some(msg) = server_err {
                if let Some(sup) = engram_guard.take() {
                    let _ = sup.shutdown().await;
                }
                return Err(msg.into());
            }
            Ok(true)
        }
    };

    if let Some(sup) = engram_guard.take() {
        let _ = sup.shutdown().await;
    }
    result
}
