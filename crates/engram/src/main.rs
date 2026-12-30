//! Entry point for the `engram` (Engram) binary.
//!
//! Preserves bare `engram` / `engram --version` output: `engram 0.1.0 (Engram)`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use engram::config::EngramConfig;
use engram::server::{EngramCore, serve, serve_stdio};
use tokio::sync::watch;

#[derive(Parser)]
#[command(name = "engram", disable_version_flag = true)]
struct Cli {
    /// Print version information and exit.
    #[arg(short = 'V', long = "version")]
    version: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the `engramd` Unix socket / mTLS TCP server.
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    /// Rebuild all disposable `.idx` caches from authoritative Markdown files.
    Reindex {
        #[arg(long)]
        config: PathBuf,
    },
    /// Run per-audience dreaming consolidation across all mind vaults.
    Dream {
        #[arg(long)]
        config: PathBuf,
    },
    /// Copy durable state directory into a backup destination.
    Backup {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Restore durable state directory from a backup source.
    Restore {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        from: PathBuf,
    },
    /// Run a single framed Synapse connection over stdin/stdout.
    Stdio {
        #[arg(long)]
        config: PathBuf,
    },
}

fn load_config_and_state(config_path: &Path) -> Result<(EngramConfig, PathBuf), String> {
    let cfg = EngramConfig::load_file(config_path).map_err(|e| e.to_string())?;
    let state_dir = cfg.effective_state_dir(config_path.parent());
    Ok((cfg, state_dir))
}

fn is_dir_nonempty(dir: &Path) -> std::io::Result<bool> {
    if !dir.exists() {
        return Ok(false);
    }
    Ok(fs::read_dir(dir)?.next().is_some())
}

fn validate_backup_source(from: &Path, state_dir: &Path) -> Result<(), String> {
    if !from.is_dir() {
        return Err(format!(
            "backup source {} does not exist or is not a directory",
            from.display()
        ));
    }
    let canon_from = fs::canonicalize(from).map_err(|e| format!("canonicalize backup: {e}"))?;
    let canon_state =
        fs::canonicalize(state_dir).map_err(|e| format!("canonicalize state_dir: {e}"))?;
    if canon_from.starts_with(&canon_state) || canon_state.starts_with(&canon_from) {
        return Err("backup source and state_dir must not overlap".to_owned());
    }
    Ok(())
}

fn clear_dir_except_lock(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() == "store.lock" {
            continue;
        }
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(path)?;
        } else {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let target = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else if ft.is_file() {
            let name = entry.file_name();
            if name == "store.lock" {
                continue;
            }
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn print_banner() {
    println!(
        "{} {} (Engram)",
        engram::SERVICE_NAME,
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.version || cli.command.is_none() {
        print_banner();
        return ExitCode::SUCCESS;
    }

    let result = match cli.command.expect("checked above") {
        Command::Serve { config } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => {
                let (tx, rx) = watch::channel(false);
                tokio::spawn(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    let _ = tx.send(true);
                });
                serve(cfg, state_dir, rx).await.map_err(|e| e.to_string())
            }
            Err(e) => Err(e),
        },
        Command::Reindex { config } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => EngramCore::open(cfg, state_dir)
                .map(|mut core| {
                    let count = core.reindex_all();
                    println!("reindexed {count} vault(s)");
                })
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        },
        Command::Dream { config } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => EngramCore::open(cfg, state_dir)
                .and_then(|mut core| core.dream_all())
                .map(|count| println!("consolidated {count} record(s)"))
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        },
        Command::Backup { config, out } => match load_config_and_state(&config) {
            Ok((_cfg, state_dir)) => match is_dir_nonempty(&out) {
                Ok(true) => Err(format!(
                    "backup destination {} is not empty; choose a fresh directory",
                    out.display()
                )),
                Ok(false) => copy_dir_recursive(&state_dir, &out)
                    .map(|()| println!("backed up {} -> {}", state_dir.display(), out.display()))
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            },
            Err(e) => Err(e),
        },
        Command::Restore { config, from } => match load_config_and_state(&config) {
            Ok((_cfg, state_dir)) => {
                let lock = engram::store::StoreLock::acquire(&state_dir).map_err(|e| e.to_string());
                match lock {
                    Ok(_guard) => validate_backup_source(&from, &state_dir).and_then(|()| {
                        let stage = state_dir
                            .parent()
                            .unwrap_or(&state_dir)
                            .join(format!(".restore-stage-{}", uuid::Uuid::now_v7()));
                        let res = copy_dir_recursive(&from, &stage)
                            .and_then(|()| clear_dir_except_lock(&state_dir))
                            .and_then(|()| copy_dir_recursive(&stage, &state_dir));
                        let _ = fs::remove_dir_all(&stage);
                        res.map(|()| {
                            println!("restored {} -> {}", from.display(), state_dir.display());
                        })
                        .map_err(|e| e.to_string())
                    }),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        Command::Stdio { config } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => serve_stdio(cfg, state_dir).await.map_err(|e| e.to_string()),
            Err(e) => Err(e),
        },
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("engram error: {msg}");
            ExitCode::FAILURE
        }
    }
}
