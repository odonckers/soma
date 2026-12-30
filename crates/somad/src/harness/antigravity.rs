//! `Antigravity` (`agy`) harness adapter supporting ACP stdio and headless stream-JSON.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::config::{HarnessPermissionMode, HarnessTransportConfig};

use super::acp::run_acp_turn;
use super::{
    CancellationToken, HarnessAdapter, HarnessError, HarnessEvent, HarnessKind,
    HarnessPermissionMediator, HarnessTurnOutcome, HarnessTurnRequest, effective_permission_mode,
};

#[derive(Debug, Default)]
pub struct AntigravityAdapter;

impl HarnessAdapter for AntigravityAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Antigravity
    }

    fn run_turn<'a>(
        &'a self,
        req: HarnessTurnRequest,
        sink: mpsc::Sender<HarnessEvent>,
        mediator: Arc<dyn HarnessPermissionMediator>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<HarnessTurnOutcome, HarnessError>> + Send + 'a>> {
        Box::pin(async move {
            let eff_mode =
                effective_permission_mode(req.profile.permission_mode, req.effective_tier);
            match req.profile.transport {
                HarnessTransportConfig::Auto | HarnessTransportConfig::Acp => {
                    let bin = req
                        .profile
                        .acp_bin
                        .clone()
                        .or_else(|| req.profile.bin.clone())
                        .unwrap_or_else(|| PathBuf::from("agy"));
                    let mut args = vec!["acp".to_owned(), "--stdio".to_owned()];
                    if eff_mode == HarnessPermissionMode::ReadOnly {
                        args.push("--sandbox".to_owned());
                    } else if eff_mode == HarnessPermissionMode::Auto {
                        args.push("--dangerously-skip-permissions".to_owned());
                    }
                    args.extend(req.profile.extra_args.clone());
                    run_acp_turn(&bin, &args, req, sink, mediator, cancel).await
                }
                HarnessTransportConfig::StreamJson => {
                    let bin = req
                        .profile
                        .bin
                        .clone()
                        .unwrap_or_else(|| PathBuf::from("agy"));
                    let mut args = vec![
                        "--print".to_owned(),
                        "--output-format".to_owned(),
                        "stream-json".to_owned(),
                        "--disable-slash-commands".to_owned(),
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
                    let mode_flag = match eff_mode {
                        HarnessPermissionMode::ReadOnly | HarnessPermissionMode::Mediate => "plan",
                        HarnessPermissionMode::AcceptEdits => "accept-edits",
                        HarnessPermissionMode::Auto => "auto",
                    };
                    args.push("--mode".to_owned());
                    args.push(mode_flag.to_owned());
                    args.extend(req.profile.extra_args.clone());
                    let prompt = req.prompt.clone();
                    super::codex::run_jsonl_subprocess(
                        &bin,
                        &args,
                        Some(&prompt),
                        req,
                        sink,
                        cancel,
                    )
                    .await
                }
            }
        })
    }
}
