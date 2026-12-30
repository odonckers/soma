//! `Claude Code` (`claude`) headless stream-JSON harness adapter.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::config::HarnessPermissionMode;

use super::codex::run_jsonl_subprocess;
use super::{
    CancellationToken, HarnessAdapter, HarnessError, HarnessEvent, HarnessKind,
    HarnessPermissionMediator, HarnessTurnOutcome, HarnessTurnRequest, effective_permission_mode,
};

#[derive(Debug, Default)]
pub struct ClaudeCodeAdapter;

impl HarnessAdapter for ClaudeCodeAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::ClaudeCode
    }

    fn run_turn<'a>(
        &'a self,
        req: HarnessTurnRequest,
        sink: mpsc::Sender<HarnessEvent>,
        _mediator: Arc<dyn HarnessPermissionMediator>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<HarnessTurnOutcome, HarnessError>> + Send + 'a>> {
        Box::pin(async move {
            let eff_mode =
                effective_permission_mode(req.profile.permission_mode, req.effective_tier);
            let bin = req
                .profile
                .bin
                .clone()
                .unwrap_or_else(|| PathBuf::from("claude"));
            let mut args = vec![
                "-p".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
                "--include-partial-messages".to_owned(),
            ];
            if let Some(ref sid) = req.resume_session_id {
                args.push("--resume".to_owned());
                args.push(sid.clone());
            }
            if let Some(ref model) = req.profile.model {
                args.push("--model".to_owned());
                args.push(model.clone());
            }
            if let Some(ref effort) = req.profile.effort {
                args.push("--effort".to_owned());
                args.push(effort.clone());
            }
            if let Some(budget) = req.profile.max_budget_usd {
                args.push("--max-budget-usd".to_owned());
                args.push(format!("{budget:.4}"));
            }
            let perm_mode = match eff_mode {
                HarnessPermissionMode::ReadOnly => "plan",
                HarnessPermissionMode::Mediate => "dontAsk",
                HarnessPermissionMode::AcceptEdits => "acceptEdits",
                HarnessPermissionMode::Auto => "bypassPermissions",
            };
            args.push("--permission-mode".to_owned());
            args.push(perm_mode.to_owned());
            args.push("--permission-prompts".to_owned());
            args.push("none".to_owned());
            if eff_mode == HarnessPermissionMode::ReadOnly {
                args.push("--restricted".to_owned());
            } else if eff_mode == HarnessPermissionMode::Auto {
                args.push("--dangerously-skip-permissions".to_owned());
            }
            args.extend(req.profile.extra_args.clone());

            let prompt = req.prompt.clone();
            run_jsonl_subprocess(&bin, &args, Some(&prompt), req, sink, cancel).await
        })
    }
}
