//! Entry point for the `soma` (Soma Node) binary (internal crate: `somad`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use somad::config::{
    EngramMode, default_config_dir, default_personal_config_toml,
    default_personal_config_toml_with_runtime, default_runtime_dir, default_state_dir, load_config,
    load_or_create_owner, validate_and_expand,
};
use somad::engram_bridge::{
    ManagedEngramSupervisor, generate_managed_engram_toml_for_config_with_state_dir,
    resolve_engram_bin_path,
};
use somad::fs_util::{ensure_private_dir, resolve_path, write_private_atomic};
use somad::server::SomadNode;
use somad::transport::paired_tls::HostTlsIdentity;
use somad::transport::peer_tls::PeerRegistry;
use somad::transport::tailscale::{CliTailscaleInspector, validate_remote_bind_addr};
use somad::transport::{pre_auth_decoder, write_async_frame};
use synapse::envelopes::RequestEnvelope;
use synapse::framing::{MAX_FRAME_BYTES, MAX_HELLO_BYTES};
use synapse::handshake::{Capability, ClientHello, ClientInfo, ServiceKind, WIRE_MAJOR};
use synapse::ids::{CommandId, RequestId};
use synapse::somad::{SomadClientFrame, SomadRequest, SomadResponse, SomadServerFrame};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(name = "soma", disable_version_flag = true)]
struct Cli {
    /// Print version string and exit.
    #[arg(short = 'V', long = "version")]
    version: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Bootstrap a default personal state directory and start Soma Node.
    Up {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        tailscale: bool,
        #[arg(long)]
        no_engram: bool,
    },
    /// Run Soma Node strictly from an existing `somad.toml` configuration.
    Serve {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        tailscale: bool,
        #[arg(long)]
        no_engram: bool,
    },
    /// Configuration inspection commands.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Request a single-use Crockford pairing code over `LocalUnixOwner`.
    Pair {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long, default_value = "device")]
        label: String,
    },
    /// Manage pinned peer enrollments and federated grants.
    Peer {
        #[command(subcommand)]
        action: PeerAction,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Validate `somad.toml` schema, Circle DAG, bot policies, and peer grants.
    Check {
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum PeerAction {
    /// Initialize peer TLS identity and print SPKI/Ed25519 pins.
    Init {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value = "soma")]
        name: String,
    },
    /// Enroll a new peer with `grant_revision = 1` and empty grants.
    Enroll {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        alias: String,
        #[arg(long)]
        host_id: Uuid,
        #[arg(long)]
        daemon_name: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        tls_spki_sha256: String,
        #[arg(long)]
        ed25519_pubkey_hex: String,
    },
    /// List enrolled peers and their grant revisions.
    Grants {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Revoke a peer enrollment using the 6-step fail-closed tear-down.
    Revoke {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        alias: String,
    },
}

fn print_version() {
    println!(
        "{} {} (Soma Node)",
        somad::SERVICE_NAME,
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.version || cli.command.is_none() {
        print_version();
        return ExitCode::SUCCESS;
    }

    match run(cli.command.expect("checked")).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("soma error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cmd: Commands) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match cmd {
        Commands::Config {
            action: ConfigAction::Check { config },
        } => {
            let raw = load_config(&config)?;
            let _expanded = validate_and_expand(&raw, None)?;
            println!("config ok: {}", config.display());
            Ok(())
        }
        Commands::Up {
            config,
            state_dir,
            tailscale,
            no_engram,
        } => {
            let explicit_state_dir = state_dir.is_some();
            let state_dir = state_dir.unwrap_or_else(default_state_dir);
            let runtime_dir = if explicit_state_dir {
                state_dir.join("run")
            } else {
                default_runtime_dir()
            };
            ensure_private_dir(&state_dir)?;
            ensure_private_dir(&runtime_dir)?;
            let cfg_path = config.unwrap_or_else(|| {
                if explicit_state_dir {
                    state_dir.join("somad.toml")
                } else {
                    default_config_dir().join("somad.toml")
                }
            });
            if !cfg_path.exists() {
                if let Some(parent) = cfg_path.parent().filter(|p| !p.as_os_str().is_empty())
                    && !parent.exists()
                {
                    ensure_private_dir(parent)?;
                }
                let content = if explicit_state_dir {
                    default_personal_config_toml(&state_dir, "local")
                } else {
                    default_personal_config_toml_with_runtime(&state_dir, &runtime_dir, "local")
                };
                write_private_atomic(&cfg_path, content.as_bytes())?;
            }
            serve_from_config(
                &cfg_path,
                state_dir,
                explicit_state_dir,
                tailscale,
                no_engram,
            )
            .await
        }
        Commands::Serve {
            config,
            state_dir,
            tailscale,
            no_engram,
        } => {
            let explicit_state_dir = state_dir.is_some();
            let state_dir = state_dir.unwrap_or_else(default_state_dir);
            ensure_private_dir(&state_dir)?;
            serve_from_config(&config, state_dir, explicit_state_dir, tailscale, no_engram).await
        }
        Commands::Pair { socket, label } => {
            let socket = socket.unwrap_or_else(|| default_runtime_dir().join("somad.sock"));
            request_pairing_code(&socket, label).await
        }
        Commands::Peer { action } => handle_peer_action(action).await,
    }
}

async fn serve_from_config(
    cfg_path: &Path,
    state_dir: PathBuf,
    explicit_state_dir: bool,
    tailscale_flag: bool,
    no_engram: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let base_dir = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw = load_config(cfg_path)?;
    let owner = (raw.mode == somad::config::DeploymentMode::Personal)
        .then(|| load_or_create_owner(&state_dir))
        .transpose()?;
    let _ = validate_and_expand(&raw, owner.as_ref())?;

    let inspector = CliTailscaleInspector;
    let use_tailscale = tailscale_flag || raw.host.tailscale.enabled;
    let mut tcp_addrs = Vec::new();
    for raw_addr in &raw.host.listen_tcp {
        let insp = if use_tailscale || !raw_addr.starts_with("127.") {
            Some(&inspector as &dyn somad::transport::tailscale::TailscaleInspector)
        } else {
            None
        };
        let (addr, _) = validate_remote_bind_addr(raw_addr, insp)?;
        tcp_addrs.push(addr);
    }
    let mut peer_addrs = Vec::new();
    for raw_addr in &raw.host.listen_peer {
        let insp = if use_tailscale || !raw_addr.starts_with("127.") {
            Some(&inspector as &dyn somad::transport::tailscale::TailscaleInspector)
        } else {
            None
        };
        let (addr, _) = validate_remote_bind_addr(raw_addr, insp)?;
        peer_addrs.push(addr);
    }

    let node = SomadNode::open_with_config_path(
        raw.clone(),
        base_dir,
        cfg_path.to_path_buf(),
        state_dir.clone(),
        None,
        Duration::from_secs(1),
    )?;

    // Optional managed `engram` child process supervisor (never in-process library link).
    let mut _engram_guard: Option<ManagedEngramSupervisor> = None;
    if !no_engram && raw.engram.effective_mode() == EngramMode::Managed {
        let engram_sock = raw.engram.socket.as_deref().map_or_else(
            || state_dir.join("run/engramd.sock"),
            |p| resolve_path(base_dir, p),
        );
        let engram_cfg_path = raw.engram.config_path.as_deref().map_or_else(
            || {
                if explicit_state_dir {
                    state_dir.join("engram.toml")
                } else {
                    default_config_dir().join("engram.toml")
                }
            },
            |p| resolve_path(base_dir, p),
        );
        if !engram_cfg_path.exists() {
            let explicit_dir = explicit_state_dir.then_some(state_dir.as_path());
            let content = generate_managed_engram_toml_for_config_with_state_dir(
                &raw,
                &node.signing_key.pubkey_sha256_hex(),
                &engram_sock,
                explicit_dir,
            );
            write_private_atomic(&engram_cfg_path, content.as_bytes())?;
        }
        let bin = resolve_engram_bin_path(raw.engram.bin_path.as_deref());
        match ManagedEngramSupervisor::spawn(&bin, &engram_cfg_path, &engram_sock).await {
            Ok(sup) => {
                _engram_guard = Some(sup);
            }
            Err(err) => {
                eprintln!(
                    "soma warning: managed engram unavailable ({err}); continuing in degraded mode"
                );
            }
        }
    }

    let unix_path = resolve_path(base_dir, &raw.host.listen_unix);
    node.serve(unix_path, tcp_addrs, peer_addrs).await?;
    Ok(())
}

async fn request_pairing_code(
    socket: &Path,
    label: String,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut stream = UnixStream::connect(socket).await?;
    let hello = SomadClientFrame::Hello(ClientHello {
        wire_version: WIRE_MAJOR,
        protocol_version: synapse::PROTOCOL_VERSION.to_owned(),
        service: ServiceKind::Somad,
        client: ClientInfo {
            name: "soma-cli".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        requested_capabilities: [Capability::DevicePairing]
            .into_iter()
            .collect::<BTreeSet<_>>(),
        auth: None,
    });
    write_async_frame(&mut stream, &hello, MAX_HELLO_BYTES).await?;
    let mut decoder = pre_auth_decoder();
    let mut buf = [0u8; 4096];
    let _server_hello = loop {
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
    let req = SomadClientFrame::Request(RequestEnvelope {
        id: RequestId(1),
        body: SomadRequest::CreatePairingCode {
            command_id: CommandId::new_v4(),
            label,
            person_id: None,
            role: None,
        },
    });
    write_async_frame(&mut stream, &req, MAX_FRAME_BYTES).await?;
    let reply = loop {
        if let Some(frame) = decoder.try_next::<SomadServerFrame>()? {
            break frame;
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err("daemon closed connection before pairing response".into());
        }
        decoder.push(&buf[..n])?;
    };
    match reply {
        SomadServerFrame::Response(env) => match env.body {
            SomadResponse::PairingCode { code, expires_at } => {
                println!("pairing_code={code}");
                println!("expires_at={expires_at}");
                println!("uri=soma-pair://localhost:7443?code={code}");
                Ok(())
            }
            other => Err(format!("unexpected response: {other:?}").into()),
        },
        SomadServerFrame::Error(err) => Err(format!("{}: {}", err.code, err.message).into()),
        other => Err(format!("unexpected frame: {other:?}").into()),
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_peer_action(
    action: PeerAction,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match action {
        PeerAction::Init { state_dir, name } => {
            let state_dir = state_dir.unwrap_or_else(default_state_dir);
            ensure_private_dir(&state_dir)?;
            let keys_dir = state_dir.join("keys");
            ensure_private_dir(&keys_dir)?;
            let signing_key =
                somad::authz::HostSigningKey::load_or_generate(&keys_dir.join("host.ed25519"))?;
            let tls_id = HostTlsIdentity::load_or_generate(
                &keys_dir.join("host.der"),
                &keys_dir.join("host.pk8"),
                &name,
            )?;
            println!("tls_spki_sha256={}", tls_id.spki_sha256_hex());
            println!("ed25519_pubkey_sha256={}", signing_key.pubkey_sha256_hex());
            Ok(())
        }
        PeerAction::Enroll {
            state_dir,
            alias,
            host_id,
            daemon_name,
            endpoint,
            tls_spki_sha256,
            ed25519_pubkey_hex,
        } => {
            let state_dir = state_dir.unwrap_or_else(default_state_dir);
            let registry = PeerRegistry::open(&state_dir)?;
            let (rec, spt) = registry
                .enroll(
                    alias,
                    host_id,
                    daemon_name,
                    endpoint,
                    tls_spki_sha256,
                    ed25519_pubkey_hex,
                )
                .await?;
            println!("enrollment_id={}", rec.enrollment_id);
            println!("grant_revision={}", rec.grant_revision);
            println!("spt_secret={spt}");
            Ok(())
        }
        PeerAction::Grants { state_dir } => {
            let state_dir = state_dir.unwrap_or_else(default_state_dir);
            let registry = PeerRegistry::open(&state_dir)?;
            for peer in registry.list().await {
                println!(
                    "{} host_id={} enrollment_id={} grant_revision={} endpoint={}",
                    peer.alias,
                    peer.host_id,
                    peer.enrollment_id,
                    peer.grant_revision,
                    peer.endpoint
                );
            }
            Ok(())
        }
        PeerAction::Revoke { state_dir, alias } => {
            let explicit_state_dir = state_dir.is_some();
            let state_dir = state_dir.unwrap_or_else(default_state_dir);
            let admin_sock = if explicit_state_dir {
                state_dir.join("run/somad-admin.sock")
            } else {
                default_runtime_dir().join("somad-admin.sock")
            };
            if admin_sock.exists()
                && let Ok(mut stream) = tokio::net::UnixStream::connect(&admin_sock).await
            {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let req = serde_json::json!({
                    "action": "revoke_peer",
                    "alias": alias,
                });
                let mut payload = serde_json::to_vec(&req)?;
                payload.push(b'\n');
                stream.write_all(&payload).await?;
                let mut resp_buf = Vec::new();
                stream.read_to_end(&mut resp_buf).await?;
                let resp: serde_json::Value = serde_json::from_slice(&resp_buf)?;
                let outcome = resp
                    .get("outcome")
                    .and_then(|v| v.as_str())
                    .unwrap_or("error");
                let new_gen = resp
                    .get("new_generation")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                return match outcome {
                    "completed" => {
                        println!("revoked={alias} policy_generation={new_gen}");
                        Ok(())
                    }
                    "pending_engram_ack" => {
                        Err(format!("revocation pending engram ack (generation={new_gen})").into())
                    }
                    "offline_fail_closed" => {
                        Err("revocation failed fsync; peer subsystem offline fail-closed".into())
                    }
                    _ => Err(resp
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("live revocation failed")
                        .into()),
                };
            }
            // Serialize offline registry + epoch + WAL mutations across concurrent CLI processes.
            let state_lock_path = state_dir.join("state.lock");
            let state_lock = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&state_lock_path)?;
            state_lock.lock()?;
            let registry = PeerRegistry::open(&state_dir)?;
            let Some(peer) = registry.get(&alias).await else {
                let _ = state_lock.unlock();
                return Err(format!("peer '{alias}' not found").into());
            };
            let epoch = Mutex::new(somad::authz::PolicyEpochStore::open_and_bump(&state_dir)?);
            let cfg_path = state_dir.join("somad.toml");
            let (local_host_id, engram_connector): (
                synapse::ids::HostId,
                std::sync::Arc<dyn somad::engram_bridge::EngramConnector>,
            ) = if cfg_path.exists() {
                let cfg = somad::config::load_config(&cfg_path)?;
                let host_id = synapse::ids::HostId::from_uuid(cfg.host.id);
                let signing_key = somad::authz::HostSigningKey::load_or_generate(
                    &state_dir.join(&cfg.host.key_file),
                )?;
                let conn = somad::server::build_engram_connector(
                    &cfg,
                    &state_dir,
                    &state_dir,
                    &signing_key,
                    None,
                )?;
                (host_id, conn)
            } else {
                (
                    synapse::ids::HostId::from_uuid(peer.host_id),
                    std::sync::Arc::new(somad::engram_bridge::DisabledEngramConnector),
                )
            };
            // Step 1: persist recovery intent (epoch bump + pending marker + daemon name) FIRST.
            let new_gen = {
                let mut guard = epoch.lock().await;
                guard
                    .begin_revocation_with_daemon(peer.enrollment_id, &peer.daemon_name)
                    .map_err(|_| {
                        "revocation failed fsync; peer subsystem offline fail-closed".to_owned()
                    })?
            };
            // Step 2: remove only the selected peer enrollment ID from peers.json.
            if registry
                .remove_enrollment_and_persist(peer.enrollment_id)
                .await
                .is_err()
            {
                registry.mark_offline_fail_closed();
                let _ = state_lock.unlock();
                return Err("revocation failed fsync; peer subsystem offline fail-closed".into());
            }
            // Step 3: durably cancel pending cross-server handoffs targeting this peer daemon.
            {
                let mut store = somad::store::EventStore::open(&state_dir).map_err(|_| {
                    "revocation failed fsync; peer subsystem offline fail-closed".to_owned()
                })?;
                if store
                    .cancel_pending_handoffs_for_peer(&peer.daemon_name)
                    .is_err()
                {
                    registry.mark_offline_fail_closed();
                    let _ = state_lock.unlock();
                    return Err(
                        "revocation failed fsync; peer subsystem offline fail-closed".into(),
                    );
                }
                if epoch
                    .lock()
                    .await
                    .clear_pending_daemon(peer.enrollment_id)
                    .is_err()
                {
                    registry.mark_offline_fail_closed();
                    let _ = state_lock.unlock();
                    return Err(
                        "revocation failed fsync; peer subsystem offline fail-closed".into(),
                    );
                }
            }
            // Release cross-process state lock BEFORE waiting on Engram (Step 4).
            let _ = state_lock.unlock();
            // Step 4: notify Engram and wait for durable ack.
            let acked = engram_connector
                .invalidate_policy_generation(local_host_id, new_gen)
                .await;
            if !acked {
                return Err(format!("revocation pending engram ack (generation={new_gen})").into());
            }
            // Step 5: clear pending_invalidation with fsync (PolicyEpochStore locks internally).
            state_lock.lock()?;
            let completed = epoch
                .lock()
                .await
                .complete_revocation(peer.enrollment_id)
                .is_ok();
            let _ = state_lock.unlock();
            if !completed {
                registry.mark_offline_fail_closed();
                return Err("revocation failed fsync; peer subsystem offline fail-closed".into());
            }
            println!("revoked={alias} policy_generation={new_gen}");
            Ok(())
        }
    }
}
