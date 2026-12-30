//! `OpenCode` (`opencode`) harness adapter supporting ACP stdio and headless JSONL.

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
};

#[derive(Debug, Default)]
pub struct OpenCodeAdapter;

impl HarnessAdapter for OpenCodeAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Opencode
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
                        .unwrap_or_else(|| PathBuf::from("opencode"));
                    let mut args = vec!["acp".to_owned(), "--standalone".to_owned()];
                    args.extend(req.profile.extra_args.clone());
                    run_acp_turn(&bin, &args, req, sink, mediator, cancel).await
                }
                HarnessTransportConfig::StreamJson => {
                    let bin = req
                        .profile
                        .bin
                        .clone()
                        .unwrap_or_else(|| PathBuf::from("opencode"));
                    let mut args = vec![
                        "run".to_owned(),
                        "--standalone".to_owned(),
                        "--archived".to_owned(),
                        "--format".to_owned(),
                        "json".to_owned(),
                    ];
                    if let Some(ref sid) = req.resume_session_id {
                        args.push("--session".to_owned());
                        args.push(sid.clone());
                    }
                    if let Some(ref model) = req.profile.model {
                        args.push("--model".to_owned());
                        args.push(model.clone());
                    }
                    if eff_mode == HarnessPermissionMode::Auto {
                        args.push("--auto".to_owned());
                    }
                    args.extend(req.profile.extra_args.clone());
                    let prompt = req.prompt.clone();
                    run_jsonl_subprocess(&bin, &args, Some(&prompt), req, sink, cancel).await
                }
            }
        })
    }
}
