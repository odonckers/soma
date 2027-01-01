//! Built-in deterministic harness adapter (default when no external harness is configured).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;

use super::{
    CancellationToken, HarnessAdapter, HarnessError, HarnessEvent, HarnessKind,
    HarnessPermissionMediator, HarnessTurnOutcome, HarnessTurnRequest, HarnessUsage, emit_log,
};

#[derive(Debug, Default)]
pub struct DeterministicAdapter;

impl HarnessAdapter for DeterministicAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Deterministic
    }

    fn run_turn<'a>(
        &'a self,
        req: HarnessTurnRequest,
        sink: mpsc::Sender<HarnessEvent>,
        _mediator: Arc<dyn HarnessPermissionMediator>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<HarnessTurnOutcome, HarnessError>> + Send + 'a>> {
        Box::pin(async move {
            let started = Instant::now();
            if cancel.is_cancelled() {
                return Err(HarnessError::Cancelled);
            }
            let session_id = req
                .resume_session_id
                .unwrap_or_else(|| format!("det-{}", req.run_id.as_uuid().simple()));
            let _ = sink
                .send(HarnessEvent::SessionEstablished {
                    external_session_id: session_id.clone(),
                })
                .await;
            let scope_label = req.issue_id.map_or_else(
                || {
                    req.thread_id
                        .map_or_else(|| "turn".to_owned(), |t| format!("thread:{t}"))
                },
                |i| format!("issue:{i}"),
            );
            emit_log(
                &sink,
                "stdout",
                &format!(
                    "started run {} for {scope_label} (bot {})",
                    req.run_id, req.bot_id
                ),
            )
            .await;
            emit_log(&sink, "stdout", &format!("prompt_len={}", req.prompt.len())).await;
            emit_log(&sink, "stdout", "completed deterministically").await;

            for chunk in ["Completed ", "run."] {
                let _ = sink
                    .send(HarnessEvent::TextDelta {
                        text: chunk.to_owned(),
                    })
                    .await;
            }
            let usage = HarnessUsage {
                input_tokens: u64::try_from(req.prompt.len() / 4).unwrap_or(0),
                output_tokens: 4,
                cached_input_tokens: 0,
                total_tokens: u64::try_from(req.prompt.len() / 4).unwrap_or(0) + 4,
                cost_usd_micros: Some(0),
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                num_turns: 1,
                model: Some("deterministic".to_owned()),
            };
            let _ = sink.send(HarnessEvent::Usage(usage.clone())).await;

            Ok(HarnessTurnOutcome {
                succeeded: true,
                cancelled: false,
                external_session_id: Some(session_id),
                reply_text: "Completed run.".to_owned(),
                usage,
                exit_reason: "completed".to_owned(),
            })
        })
    }
}
