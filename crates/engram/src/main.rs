//! Entry point for the `engram` (Engram) binary.
//!
//! Preserves bare `engram` / `engram --version` output: `engram 0.1.0 (Engram)`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use engram::config::EngramConfig;
use engram::server::{EngramCore, serve_split, serve_stdio_split};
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

fn canonical_with_missing(path: &Path) -> std::io::Result<PathBuf> {
    if path.exists() {
        return fs::canonicalize(path);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut existing = abs.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        }
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }
    let mut base = fs::canonicalize(existing)?;
    for comp in tail.into_iter().rev() {
        base.push(comp);
    }
    Ok(base)
}

fn check_no_overlap(a: &Path, b: &Path, label: &str) -> Result<(), String> {
    let ca = canonical_with_missing(a).map_err(|e| format!("canonicalize {label}: {e}"))?;
    let cb = canonical_with_missing(b).map_err(|e| format!("canonicalize state_dir: {e}"))?;
    if ca.starts_with(&cb) || cb.starts_with(&ca) {
        return Err(format!("{label} and state_dir must not overlap"));
    }
    Ok(())
}

fn validate_backup_source(from: &Path, state_dir: &Path) -> Result<(), String> {
    if !from.is_dir() {
        return Err(format!(
            "backup source {} does not exist or is not a directory",
            from.display()
        ));
    }
    check_no_overlap(from, state_dir, "backup source")?;
    let log_id_path = from.join("log_id");
    if !log_id_path.is_file() {
        return Err(format!(
            "backup source {} is missing required log_id file",
            from.display()
        ));
    }
    if !from.join("minds").is_dir() {
        return Err(format!(
            "backup source {} is missing required minds directory",
            from.display()
        ));
    }
    Ok(())
}

type MoveLog = Vec<(PathBuf, PathBuf)>;

fn move_dir_entries_except_lock(
    src: &Path,
    dst: &Path,
) -> Result<MoveLog, (std::io::Error, MoveLog)> {
    if let Err(e) = fs::create_dir_all(dst) {
        return Err((e, Vec::new()));
    }
    let entries = match fs::read_dir(src) {
        Ok(rd) => rd,
        Err(e) => return Err((e, Vec::new())),
    };
    let mut moved = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => return Err((e, moved)),
        };
        if entry.file_name() == "store.lock" {
            continue;
        }
        let from_p = entry.path();
        let to_p = dst.join(entry.file_name());
        if let Err(e) = fs::rename(&from_p, &to_p) {
            return Err((e, moved));
        }
        moved.push((from_p, to_p));
    }
    Ok(moved)
}

fn rollback_moves(moved: Vec<(PathBuf, PathBuf)>) -> Result<(), String> {
    let mut errs = Vec::new();
    for (orig, curr) in moved.into_iter().rev() {
        if let Err(e) = fs::rename(&curr, &orig) {
            errs.push(format!("{} -> {}: {e}", curr.display(), orig.display()));
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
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

fn collect_backup_manifest(
    root: &Path,
    cur: &Path,
    out: &mut std::collections::BTreeMap<String, String>,
) -> std::io::Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_backup_manifest(root, &path, out)?;
        } else if ft.is_file() {
            let name = entry.file_name();
            if name == "store.lock" || name == "backup_manifest.json" {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .map_err(std::io::Error::other)?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&path)?;
            out.insert(rel, engram::config::sha256_hex(&bytes));
        }
    }
    Ok(())
}

fn write_backup_manifest(dir: &Path) -> Result<(), String> {
    let mut manifest = std::collections::BTreeMap::new();
    collect_backup_manifest(dir, dir, &mut manifest).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    engram::store::write_atomic_0600(&dir.join("backup_manifest.json"), &bytes)
        .map_err(|e| e.to_string())
}

fn verify_backup_manifest(dir: &Path) -> Result<(), String> {
    let manifest_path = dir.join("backup_manifest.json");
    if !manifest_path.is_file() {
        return Err(format!(
            "backup source {} is missing required backup_manifest.json",
            dir.display()
        ));
    }
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("read backup_manifest.json: {e}"))?;
    let expected: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&raw).map_err(|e| format!("parse backup_manifest.json: {e}"))?;
    let mut actual = std::collections::BTreeMap::new();
    collect_backup_manifest(dir, dir, &mut actual).map_err(|e| e.to_string())?;
    if actual != expected {
        return Err(
            "backup manifest verification failed: missing, extra, or modified files".to_owned(),
        );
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
#[allow(clippy::too_many_lines)]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.version || cli.command.is_none() {
        print_banner();
        return ExitCode::SUCCESS;
    }

    let result = match cli.command.expect("checked above") {
        Command::Serve { config } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => {
                let data_dir = cfg.effective_data_dir();
                let cache_dir = cfg.effective_cache_dir();
                let (tx, rx) = watch::channel(false);
                tokio::spawn(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    let _ = tx.send(true);
                });
                serve_split(cfg, state_dir, data_dir, cache_dir, rx)
                    .await
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e),
        },
        Command::Reindex { config } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => {
                let data_dir = cfg.effective_data_dir();
                let cache_dir = cfg.effective_cache_dir();
                EngramCore::open_split(cfg, state_dir, data_dir, cache_dir)
                    .map(|mut core| {
                        let count = core.reindex_all();
                        println!("reindexed {count} vault(s)");
                    })
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e),
        },
        Command::Dream { config } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => {
                let data_dir = cfg.effective_data_dir();
                let cache_dir = cfg.effective_cache_dir();
                EngramCore::open_split(cfg, state_dir, data_dir, cache_dir)
                    .and_then(|mut core| core.dream_all())
                    .map(|count| println!("consolidated {count} record(s)"))
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e),
        },
        Command::Backup { config, out } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => {
                let data_dir = cfg.effective_data_dir();
                if let Err(e) = check_no_overlap(&out, &state_dir, "backup destination") {
                    Err(e)
                } else if data_dir != state_dir
                    && let Err(e) = check_no_overlap(&out, &data_dir, "backup destination")
                {
                    Err(e)
                } else {
                    match engram::store::StoreLock::acquire(&state_dir) {
                        Err(e) => Err(format!("cannot backup while store is busy: {e}")),
                        Ok(_guard) => match is_dir_nonempty(&out) {
                            Ok(true) => Err(format!(
                                "backup destination {} is not empty; choose a fresh directory",
                                out.display()
                            )),
                            Ok(false) => copy_dir_recursive(&state_dir, &out)
                                .and_then(|()| {
                                    let minds_src = data_dir.join("minds");
                                    if data_dir != state_dir && minds_src.is_dir() {
                                        copy_dir_recursive(&minds_src, &out.join("minds"))
                                    } else {
                                        Ok(())
                                    }
                                })
                                .map_err(|e| e.to_string())
                                .and_then(|()| write_backup_manifest(&out))
                                .map(|()| {
                                    println!(
                                        "backed up {} -> {}",
                                        state_dir.display(),
                                        out.display()
                                    );
                                }),
                            Err(e) => Err(e.to_string()),
                        },
                    }
                }
            }
            Err(e) => Err(e),
        },
        Command::Restore { config, from } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => {
                let data_dir = cfg.effective_data_dir();
                let lock = engram::store::StoreLock::acquire(&state_dir).map_err(|e| e.to_string());
                match lock {
                    Ok(_guard) => validate_backup_source(&from, &state_dir).and_then(|()| {
                        let id = uuid::Uuid::now_v7();
                        let parent = state_dir.parent().unwrap_or(&state_dir);
                        let stage = parent.join(format!(".restore-stage-{id}"));
                        let prev = parent.join(format!(".restore-prev-{id}"));
                        let stage_res = (|| -> Result<(), String> {
                            copy_dir_recursive(&from, &stage).map_err(|e| e.to_string())?;
                            verify_backup_manifest(&stage)?;
                            // Validate all durable Markdown records and doc_meta sidecars strictly
                            // before touching live state.
                            engram::store::minds::MindStore::validate_dir(&stage)
                                .map_err(|e| format!("invalid backup markdown: {e}"))?;
                            engram::store::docs::DocStore::validate_dir(&stage)
                                .map_err(|e| format!("invalid backup doc_meta: {e}"))?;
                            // Validate the entire staged backup by opening it with EngramCore
                            // before touching the live state_dir.
                            let validated = EngramCore::open(cfg, stage.clone())
                                .map_err(|e| format!("invalid backup contents: {e}"))?;
                            for mem_id in validated.ledger.referenced_memory_ids() {
                                if !validated.mind_store.has_memory_or_tombstone(mem_id) {
                                    return Err(format!(
                                        "invalid backup contents: missing markdown record for committed memory {mem_id}"
                                    ));
                                }
                            }
                            drop(validated);
                            // Rotate log_id so clients holding pre-rollback cursors resync.
                            let rotated = uuid::Uuid::now_v7().to_string();
                            engram::store::write_atomic_0600(
                                &stage.join("log_id"),
                                rotated.as_bytes(),
                            )
                            .map_err(|e| e.to_string())?;
                            Ok(())
                        })();
                        if let Err(err) = stage_res {
                            let _ = fs::remove_dir_all(&stage);
                            return Err(err);
                        }
                        let minds_stage = data_dir.join(format!(".restore-minds-stage-{id}"));
                        let minds_prev = data_dir.join(format!(".restore-minds-prev-{id}"));
                        let target_minds = data_dir.join("minds");
                        let split_minds = data_dir != state_dir && stage.join("minds").is_dir();
                        if split_minds {
                            if let Some(p) = target_minds.parent() {
                                fs::create_dir_all(p).map_err(|e| e.to_string())?;
                            }
                            if let Err(e) = copy_dir_recursive(&stage.join("minds"), &minds_stage) {
                                let _ = fs::remove_dir_all(&stage);
                                let _ = fs::remove_dir_all(&minds_stage);
                                return Err(format!("failed to stage restored minds: {e}"));
                            }
                            let _ = fs::remove_dir_all(stage.join("minds"));
                        }
                        let parked = match move_dir_entries_except_lock(&state_dir, &prev) {
                            Ok(m) => m,
                            Err((e, partial)) => {
                                let rb = rollback_moves(partial);
                                let _ = fs::remove_dir_all(&stage);
                                let _ = fs::remove_dir_all(&minds_stage);
                                return match rb {
                                    Ok(()) => {
                                        let _ = fs::remove_dir_all(&prev);
                                        Err(format!("failed to park existing state: {e}"))
                                    }
                                    Err(rbe) => Err(format!(
                                        "failed to park existing state: {e} (rollback errors: {rbe}; recovery preserved at {})",
                                        prev.display()
                                    )),
                                };
                            }
                        };
                        if let Err((e, partial_stage)) =
                            move_dir_entries_except_lock(&stage, &state_dir)
                        {
                            // Reverse any staged moves first, then reverse parked moves.
                            let rb_stage = rollback_moves(partial_stage);
                            let rb_prev = rollback_moves(parked);
                            let _ = fs::remove_dir_all(&stage);
                            let _ = fs::remove_dir_all(&minds_stage);
                            return match (rb_stage, rb_prev) {
                                (Ok(()), Ok(())) => {
                                    let _ = fs::remove_dir_all(&prev);
                                    Err(format!("failed to install restored state: {e}"))
                                }
                                (rs, rp) => Err(format!(
                                    "failed to install restored state: {e} (rollback stage={rs:?}, prev={rp:?}; recovery preserved at {})",
                                    prev.display()
                                )),
                            };
                        }
                        if split_minds {
                            let had_minds = target_minds.exists();
                            if had_minds && let Err(e) = fs::rename(&target_minds, &minds_prev) {
                                let _ = move_dir_entries_except_lock(&state_dir, &stage);
                                let _ = rollback_moves(parked);
                                let _ = fs::remove_dir_all(&stage);
                                let _ = fs::remove_dir_all(&minds_stage);
                                let _ = fs::remove_dir_all(&prev);
                                return Err(format!("failed to park existing minds: {e}"));
                            }
                            if let Err(e) = fs::rename(&minds_stage, &target_minds) {
                                if had_minds {
                                    let _ = fs::rename(&minds_prev, &target_minds);
                                }
                                let _ = move_dir_entries_except_lock(&state_dir, &stage);
                                let _ = rollback_moves(parked);
                                let _ = fs::remove_dir_all(&stage);
                                let _ = fs::remove_dir_all(&minds_stage);
                                let _ = fs::remove_dir_all(&prev);
                                return Err(format!("failed to install restored minds: {e}"));
                            }
                            let _ = fs::remove_dir_all(&minds_prev);
                        }
                        let _ = fs::remove_dir_all(&stage);
                        let _ = fs::remove_dir_all(&prev);
                        println!("restored {} -> {}", from.display(), state_dir.display());
                        Ok(())
                    }),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        Command::Stdio { config } => match load_config_and_state(&config) {
            Ok((cfg, state_dir)) => {
                let data_dir = cfg.effective_data_dir();
                let cache_dir = cfg.effective_cache_dir();
                serve_stdio_split(cfg, state_dir, data_dir, cache_dir)
                    .await
                    .map_err(|e| e.to_string())
            }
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
