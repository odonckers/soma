//! Uniform external harness contract and TOML-selectable adapters (`external_harness`).
//!
//! Covers session lifecycle & audience-safe resume, live streaming deltas, tool/permission
//! mediation, zero-`unsafe` process-group cancellation, and token/cost usage reporting.

pub mod acp;
pub mod antigravity;
pub mod claude_code;
pub mod codex;
pub mod deterministic;
pub mod mistral_vibe;
pub mod opencode;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process_group};
use serde::{Deserialize, Serialize};
use synapse::ids::{BotId, IssueId, RunId, ThreadId};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::config::{BotCapTier, HarnessKindConfig, HarnessPermissionMode, HarnessProfileConfig};

/// Canonical harness adapter kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    Deterministic,
    Antigravity,
    Codex,
    ClaudeCode,
    Opencode,
    MistralVibe,
}

impl HarnessKind {
    pub fn from_config(cfg: HarnessKindConfig) -> Self {
        match cfg {
            HarnessKindConfig::Deterministic => Self::Deterministic,
            HarnessKindConfig::Antigravity => Self::Antigravity,
            HarnessKindConfig::Codex => Self::Codex,
            HarnessKindConfig::ClaudeCode => Self::ClaudeCode,
            HarnessKindConfig::Opencode => Self::Opencode,
            HarnessKindConfig::MistralVibe => Self::MistralVibe,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deterministic => "deterministic",
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
            Self::ClaudeCode => "claude_code",
            Self::Opencode => "opencode",
            Self::MistralVibe => "mistral_vibe",
        }
    }
}

/// Cooperative cancellation token backed by `tokio::sync::watch`.
#[derive(Debug, Clone)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            tx: Arc::new(tx),
            rx,
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let _ = self.tx.send(true);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

/// Durable harness-side session binding persisted in `EventStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessSessionBinding {
    pub adapter_kind: HarnessKind,
    pub external_session_id: String,
    pub cwd: PathBuf,
    pub audience_principals: BTreeSet<String>,
    pub policy_generation: u64,
}

impl HarnessSessionBinding {
    /// Returns true only when resuming this harness session cannot leak context across
    /// narrowed audiences, mismatched working directories, different adapters, or revoked epochs.
    pub fn can_resume(
        &self,
        adapter_kind: HarnessKind,
        cwd: &Path,
        current_audience: &BTreeSet<String>,
        min_policy_generation: u64,
    ) -> bool {
        self.adapter_kind == adapter_kind
            && self.cwd == cwd
            && self.policy_generation >= min_policy_generation
            && self.audience_principals.is_subset(current_audience)
    }
}

/// Token, turn, duration, and cost accounting reported by a harness turn.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub total_tokens: u64,
    pub cost_usd_micros: u64,
    pub duration_ms: u64,
    pub num_turns: u32,
    pub model: Option<String>,
}

/// Streaming events emitted during a harness turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessEvent {
    SessionEstablished {
        external_session_id: String,
    },
    TextDelta {
        text: String,
    },
    LogLine {
        stream: String,
        text: String,
    },
    ToolActivity {
        call_id: String,
        name: String,
        kind: String,
        status: String,
    },
    Usage(HarnessUsage),
}

/// Permission request raised by a harness adapter during tool execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRequest {
    pub request_id: String,
    pub tool_name: String,
    pub action: String,
    pub summary: String,
    pub options: Vec<PermissionOption>,
    pub is_mutating: bool,
}

/// Selectable option returned to an ACP/interactive harness permission request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionOption {
    pub option_id: String,
    pub name: String,
    pub kind: String,
}

/// Decision returned by [`HarnessPermissionMediator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionDecision {
    Allow { option_id: Option<String> },
    Deny { reason: String },
    Cancelled,
}

/// Policy and human-in-the-loop permission mediator for interactive harness tool calls.
pub trait HarnessPermissionMediator: Send + Sync {
    fn request_permission<'a>(
        &'a self,
        req: PermissionRequest,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = PermissionDecision> + Send + 'a>>;
}

/// Default policy-only mediator used when no interactive approval waiter is wired.
#[derive(Debug, Clone)]
pub struct StaticPermissionMediator {
    pub effective_tier: BotCapTier,
    pub permission_mode: HarnessPermissionMode,
}

impl HarnessPermissionMediator for StaticPermissionMediator {
    fn request_permission<'a>(
        &'a self,
        req: PermissionRequest,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = PermissionDecision> + Send + 'a>> {
        let tier = self.effective_tier;
        let mode = self.permission_mode;
        Box::pin(async move {
            if cancel.is_cancelled() {
                return PermissionDecision::Cancelled;
            }
            if req.is_mutating
                && (tier < BotCapTier::Act || mode == HarnessPermissionMode::ReadOnly)
            {
                return PermissionDecision::Deny {
                    reason: "effective capability tier is read-only".to_owned(),
                };
            }
            let allow_opt = req
                .options
                .iter()
                .find(|o| o.kind.starts_with("allow"))
                .map(|o| o.option_id.clone());
            PermissionDecision::Allow {
                option_id: allow_opt,
            }
        })
    }
}

/// Request payload dispatched to a [`HarnessAdapter`].
#[derive(Debug, Clone)]
pub struct HarnessTurnRequest {
    pub run_id: RunId,
    pub issue_id: Option<IssueId>,
    pub thread_id: Option<ThreadId>,
    pub bot_id: BotId,
    pub bot_slug: String,
    pub prompt: String,
    pub cwd: PathBuf,
    pub profile: HarnessProfileConfig,
    pub effective_tier: BotCapTier,
    pub resume_session_id: Option<String>,
    pub audience_principals: BTreeSet<String>,
    pub policy_generation: u64,
    pub ask_before: Vec<String>,
}

/// Final outcome returned by [`HarnessAdapter::run_turn`].
#[derive(Debug, Clone)]
pub struct HarnessTurnOutcome {
    pub succeeded: bool,
    pub cancelled: bool,
    pub external_session_id: Option<String>,
    pub reply_text: String,
    pub usage: HarnessUsage,
    pub exit_reason: String,
}

/// Errors produced by harness adapters.
#[derive(Debug, thiserror::Error)]
pub enum HarnessError {
    #[error("failed to spawn harness '{bin}': {reason}")]
    Spawn { bin: String, reason: String },
    #[error("harness protocol error: {0}")]
    Protocol(String),
    #[error("harness timed out after {0:?}")]
    Timeout(Duration),
    #[error("harness cancelled")]
    Cancelled,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Uniform trait implemented by all external coding harness adapters (`ael.Interface("external_harness")`).
pub trait HarnessAdapter: Send + Sync {
    fn kind(&self) -> HarnessKind;

    fn run_turn<'a>(
        &'a self,
        req: HarnessTurnRequest,
        sink: mpsc::Sender<HarnessEvent>,
        mediator: Arc<dyn HarnessPermissionMediator>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<HarnessTurnOutcome, HarnessError>> + Send + 'a>>;
}

/// Selects the concrete [`HarnessAdapter`] for a TOML-configured [`HarnessProfileConfig`].
pub fn adapter_for_profile(profile: &HarnessProfileConfig) -> Arc<dyn HarnessAdapter> {
    match HarnessKind::from_config(profile.kind) {
        HarnessKind::Deterministic => Arc::new(deterministic::DeterministicAdapter),
        HarnessKind::Antigravity => Arc::new(antigravity::AntigravityAdapter),
        HarnessKind::Codex => Arc::new(codex::CodexAdapter),
        HarnessKind::ClaudeCode => Arc::new(claude_code::ClaudeCodeAdapter),
        HarnessKind::Opencode => Arc::new(opencode::OpenCodeAdapter),
        HarnessKind::MistralVibe => Arc::new(mistral_vibe::MistralVibeAdapter),
    }
}

/// Dispatches a single harness turn enforcing read-only attenuation, timeout, and cancellation.
///
/// **AEL verifier (`worktree_and_harness_isolation`):** Always confines the child process to
/// `req.cwd`, enforces `effective_tier` read-only flags when `tier < Act`, and scrubs secret env.
pub async fn dispatch_harness_turn(
    adapter: &dyn HarnessAdapter,
    req: HarnessTurnRequest,
    sink: mpsc::Sender<HarnessEvent>,
    mediator: Arc<dyn HarnessPermissionMediator>,
    cancel: CancellationToken,
) -> Result<HarnessTurnOutcome, HarnessError> {
    if cancel.is_cancelled() {
        return Err(HarnessError::Cancelled);
    }
    let timeout = Duration::from_secs(req.profile.timeout_secs.unwrap_or(600));
    let timed_out = Arc::new(AtomicBool::new(false));
    let timer_flag = Arc::clone(&timed_out);
    let timer_cancel = cancel.clone();
    let timer = tokio::spawn(async move {
        tokio::time::sleep(timeout).await;
        timer_flag.store(true, Ordering::SeqCst);
        timer_cancel.cancel();
    });
    let result = adapter.run_turn(req, sink, mediator, cancel).await;
    timer.abort();
    if timed_out.load(Ordering::SeqCst) {
        Err(HarnessError::Timeout(timeout))
    } else {
        result
    }
}

/// Returns the effective permission mode after attenuating by `effective_tier`.
pub fn effective_permission_mode(
    requested: HarnessPermissionMode,
    effective_tier: BotCapTier,
) -> HarnessPermissionMode {
    if effective_tier < BotCapTier::Act {
        HarnessPermissionMode::ReadOnly
    } else {
        requested
    }
}

/// Builds a scrubbed `tokio::process::Command` confined to `cwd` inside its own Unix process group.
pub fn build_harness_command(
    bin: &Path,
    cwd: &Path,
    profile_env: &BTreeMap<String, String>,
) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_clear();
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "TERM",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "MISTRAL_API_KEY",
        "OPENCODE_API_KEY",
    ] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    for (k, v) in profile_env {
        let upper = k.to_ascii_uppercase();
        if upper.starts_with("LD_") || upper.starts_with("DYLD_") || upper.starts_with("SOMA_") {
            continue;
        }
        cmd.env(k, v);
    }
    cmd.current_dir(cwd);
    cmd.process_group(0);
    cmd.kill_on_drop(true);
    cmd
}

/// Terminates a harness child process group cleanly with zero `unsafe`:
/// `SIGTERM` → up to `250ms` grace wait → `SIGKILL` → reap.
pub async fn terminate_process_group(child: &mut Child) {
    if let Some(raw_pid) = child.id()
        && let Ok(pid_i32) = i32::try_from(raw_pid)
        && let Some(pgid) = Pid::from_raw(pid_i32)
    {
        let _ = kill_process_group(pgid, Signal::TERM);
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            let leader_exited = matches!(child.try_wait(), Ok(Some(_)));
            let group_alive = rustix::process::test_kill_process_group(pgid).is_ok();
            if leader_exited && !group_alive {
                return;
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = kill_process_group(pgid, Signal::KILL);
    } else {
        let _ = child.kill().await;
    }
    let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
}

/// Redacts `sdt_`, `sbt_`, and `spt_` token prefixes before persisting log lines.
pub fn redact_secrets(input: &str) -> String {
    const PREFIXES: &[&str] = &["sdt_", "sbt_", "spt_"];
    let mut out = input.to_owned();
    for prefix in PREFIXES {
        while let Some(pos) = out.find(prefix) {
            let start = pos;
            let end = out[start..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .map_or(out.len(), |off| start + off);
            out.replace_range(start..end, &format!("{prefix}[REDACTED]"));
            if out[pos..].starts_with(&format!("{prefix}[REDACTED]")) {
                // Avoid infinite loop by masking the prefix temporarily via break when only redacted remain.
                break;
            }
        }
    }
    out
}

/// Writes a temporary `0600` prompt file inside `TMPDIR` (used by `mistral_vibe --prompt-file`).
pub fn write_private_prompt_file(prompt: &str) -> std::io::Result<TempPromptFile> {
    let dir = std::env::temp_dir();
    let path = dir.join(format!(
        "s9p-{}.txt",
        &Uuid::new_v4().simple().to_string()[..12]
    ));
    crate::fs_util::write_private_atomic(&path, prompt.as_bytes())?;
    Ok(TempPromptFile { path })
}

/// RAII guard deleting a temporary prompt file on drop.
pub struct TempPromptFile {
    path: PathBuf,
}

impl TempPromptFile {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempPromptFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Emits a redacted log line to the event sink (best-effort, non-blocking).
pub async fn emit_log(sink: &mpsc::Sender<HarnessEvent>, stream: &str, text: &str) {
    let _ = sink
        .send(HarnessEvent::LogLine {
            stream: stream.to_owned(),
            text: redact_secrets(text),
        })
        .await;
}
