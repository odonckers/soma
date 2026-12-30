//! `Mistral Vibe` (`vibe` / `vibe-acp`) harness adapter supporting ACP stdio and `--prompt-file`.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::config::{HarnessPermissionMode, HarnessTransportConfig};

use super::acp::run_acp_turn;
use super::codex::run_jsonl_subprocess;
use super::{
    CancellationToken, HarnessAdapter, HarnessError, HarnessEvent, HarnessKind,
    HarnessPermissionMediator, HarnessTurnOutcome, HarnessTurnRequest, effective_permission_mode,
    write_private_prompt_file,
};

#[derive(Debug, Default)]
pub struct MistralVibeAdapter;

impl HarnessAdapter for MistralVibeAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::MistralVibe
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
                        .unwrap_or_else(|| PathBuf::from("vibe-acp"));
                    let args = req.profile.extra_args.clone();
                    run_acp_turn(&bin, &args, req, sink, mediator, cancel).await
                }
                HarnessTransportConfig::StreamJson => {
                    let bin = req
                        .profile
                        .bin
                        .clone()
                        .unwrap_or_else(|| PathBuf::from("vibe"));
                    let prompt_file = write_private_prompt_file(&req.prompt)?;
                    let mut args = vec![
                        "--prompt-file".to_owned(),
                        prompt_file.path().to_string_lossy().to_string(),
                        "--output".to_owned(),
                        "streaming".to_owned(),
                    ];
                    if let Some(ref sid) = req.resume_session_id {
                        args.push("--resume".to_owned());
                        args.push(sid.clone());
                    }
                    if let Some(turns) = req.profile.max_turns {
                        args.push("--max-turns".to_owned());
                        args.push(turns.to_string());
                    }
                    if let Some(price) = req.profile.max_budget_usd {
                        args.push("--max-price".to_owned());
                        args.push(format!("{price:.4}"));
                    }
                    if eff_mode == HarnessPermissionMode::Auto {
                        args.push("--auto-approve".to_owned());
                    }
                    args.extend(req.profile.extra_args.clone());
                    let res = run_jsonl_subprocess(&bin, &args, None, req, sink, cancel).await;
                    drop(prompt_file);
                    res
                }
            }
        })
    }
}
