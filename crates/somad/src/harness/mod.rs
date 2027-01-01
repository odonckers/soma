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
    #[serde(default)]
    pub provider_fingerprint: String,
}

/// Computes a deterministic SHA-256 fingerprint of a bot's effective provider invocation.
///
/// Changing `command`/`bin`/`acp_bin`, prepended `args`, `extra_args`, or any `env` entry
/// changes the fingerprint so `--resume` session IDs never leak across account profiles.
pub fn compute_provider_fingerprint(
    adapter_kind: HarnessKind,
    profile: &HarnessProfileConfig,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let feed = |h: &mut Sha256, tag: &[u8], val: &[u8]| {
        h.update(tag);
        h.update((val.len() as u64).to_le_bytes());
        h.update(val);
    };
    feed(&mut hasher, b"kind:", adapter_kind.as_str().as_bytes());
    let eff_cmd = profile.effective_command().unwrap_or_default();
    feed(&mut hasher, b"cmd:", eff_cmd.as_bytes());
    if let Some(ref model) = profile.model {
        feed(&mut hasher, b"model_present:", b"1");
        feed(&mut hasher, b"model:", model.as_bytes());
    } else {
        feed(&mut hasher, b"model_present:", b"0");
    }
    if let Some(ref args) = profile.args {
        feed(&mut hasher, b"args_present:", b"1");
        for a in args {
            feed(&mut hasher, b"arg:", a.as_bytes());
        }
    } else {
        feed(&mut hasher, b"args_present:", b"0");
    }
    for a in &profile.extra_args {
        feed(&mut hasher, b"extra:", a.as_bytes());
    }
    for (k, v) in &profile.env {
        feed(&mut hasher, b"envk:", k.as_bytes());
        feed(&mut hasher, b"envv:", v.as_bytes());
    }
    crate::fs_util::hex_encode(&hasher.finalize())
}

impl HarnessSessionBinding {
    /// Returns true only when resuming this harness session cannot leak context across
    /// narrowed audiences, mismatched working directories, different adapters, changed
    /// provider overrides, or revoked epochs.
    pub fn can_resume(
        &self,
        adapter_kind: HarnessKind,
        cwd: &Path,
        current_audience: &BTreeSet<String>,
        min_policy_generation: u64,
        provider_fingerprint: &str,
    ) -> bool {
        self.adapter_kind == adapter_kind
            && self.cwd == cwd
            && self.policy_generation >= min_policy_generation
            && current_audience.is_subset(&self.audience_principals)
            && self.provider_fingerprint == provider_fingerprint
    }
}

/// Token, turn, duration, and cost accounting reported by a harness turn.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub total_tokens: u64,
    /// Authoritative provider-reported cost in micro-USD (`None` when unreported,
    /// `Some(0)` when genuinely `$0.00`).
    pub cost_usd_micros: Option<u64>,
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
    /// Structured OpenTelemetry-aligned observation emitted at the harness boundary (`ADR-0014`).
    TraceObservation(TraceObservation),
}

/// Structured trace observation emitted by harness adapters (`ADR-0014` §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceObservation {
    StepStart {
        source_event_id: Option<String>,
        native_call_id: String,
        parent_native_call_id: Option<String>,
        kind: synapse::somad::TraceStepKind,
        name: String,
        content_type: synapse::somad::TraceContentType,
        attributes: BTreeMap<String, serde_json::Value>,
    },
    StepChunk {
        source_event_id: Option<String>,
        native_call_id: String,
        field: synapse::somad::TracePayloadField,
        content_type: synapse::somad::TraceContentType,
        data: String,
    },
    StepFinish {
        source_event_id: Option<String>,
        native_call_id: String,
        status: synapse::somad::TraceStepStatus,
        attributes: BTreeMap<String, serde_json::Value>,
        usage: Option<crate::observability::StepUsageMetrics>,
        counters: Option<crate::observability::StepWorkCounters>,
    },
    ConsoleOnlyObserved,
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
        if crate::config::is_forbidden_env_key(k) {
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

pub(crate) fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "BEARER",
        "COOKIE",
        "PRIVATE",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

/// Redacts known secret prefixes (`sdt_`, `sbt_`, `spt_`, `sk-ant-`, `sk-`,
/// `github_pat_`, `ghp_`, `ghs_`, `gho_`, `ghu_`, `glpat-`, `gloas-`, `gldt-`)
/// before persisting log lines, tracker diagnostics, WAL events, or error frames.
pub fn redact_secrets(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "sdt_",
        "sbt_",
        "spt_",
        "sk-ant-",
        "sk-",
        "github_pat_",
        "ghp_",
        "ghs_",
        "gho_",
        "ghu_",
        "glpat-",
        "gloas-",
        "gldt-",
    ];
    let mut out = input.to_owned();
    for prefix in PREFIXES {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find(prefix) {
            let start = search_from + rel;
            let rest = &out[start + prefix.len()..];
            if rest.starts_with("[REDACTED]") {
                search_from = start + prefix.len() + "[REDACTED]".len();
                continue;
            }
            let end_rel = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .unwrap_or(rest.len());
            if end_rel == 0 {
                search_from = start + prefix.len();
                continue;
            }
            let replacement = format!("{prefix}[REDACTED]");
            out.replace_range(start..start + prefix.len() + end_rel, &replacement);
            search_from = start + replacement.len();
        }
    }
    out
}

/// Redacts known secret prefixes plus any sensitive `profile.env` value (`len >= 4`).
pub fn redact_secrets_with_env(input: &str, env: &BTreeMap<String, String>) -> String {
    let mut out = redact_secrets(input);
    let mut secrets: Vec<&str> = env
        .iter()
        .filter(|(k, v)| is_sensitive_env_key(k) && v.len() >= 4)
        .map(|(_, v)| v.as_str())
        .collect();
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for secret in secrets {
        if out.contains(secret) {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

/// Formats an actionable, secret-redacted [`HarnessError::Spawn`] diagnostic.
pub fn format_spawn_error(
    bin: &Path,
    bot_slug: &str,
    err: &std::io::Error,
    env: &BTreeMap<String, String>,
) -> HarnessError {
    let cmd_str = bin.display().to_string();
    let reason = match err.kind() {
        std::io::ErrorKind::NotFound => {
            if bin.is_absolute() {
                format!(
                    "executable '{cmd_str}' does not exist; update bots.{bot_slug}.provider.command"
                )
            } else {
                format!(
                    "command '{cmd_str}' was not found on PATH; install it or set an absolute path in bots.{bot_slug}.provider.command"
                )
            }
        }
        std::io::ErrorKind::PermissionDenied => {
            format!(
                "executable '{cmd_str}' is not executable (permission denied); check chmod +x or update bots.{bot_slug}.provider.command"
            )
        }
        _ => err.to_string(),
    };
    HarnessError::Spawn {
        bin: redact_secrets_with_env(&cmd_str, env),
        reason: redact_secrets_with_env(&reason, env),
    }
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

/// Emits a log line redacted against both known token prefixes and sensitive `profile.env` values.
pub async fn emit_log_with_env(
    sink: &mpsc::Sender<HarnessEvent>,
    stream: &str,
    text: &str,
    env: &BTreeMap<String, String>,
) {
    let _ = sink
        .send(HarnessEvent::LogLine {
            stream: stream.to_owned(),
            text: redact_secrets_with_env(text, env),
        })
        .await;
}
