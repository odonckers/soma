//! Uniform run-execution seam so `OOS-9` plugs external harnesses without refactoring `somad`.

use std::future::Future;
use std::pin::Pin;

use synapse::ids::{BotId, IssueId, RunId};

/// Output produced by a deterministic or external harness execution.
#[derive(Debug, Clone)]
pub struct RunExecutionOutput {
    pub log_lines: Vec<(String, String)>,
    pub summary_delta_chunks: Vec<String>,
    pub succeeded: bool,
}

/// Seam implemented by built-in deterministic runner and future external harness adapters (`OOS-9`).
pub trait RunExecutor: Send + Sync {
    fn execute_run<'a>(
        &'a self,
        run_id: RunId,
        issue_id: IssueId,
        bot_id: BotId,
        prompt: String,
    ) -> Pin<Box<dyn Future<Output = RunExecutionOutput> + Send + 'a>>;
}

/// Deterministic built-in executor for testing `TaskRunRecord`, `RunLogLine`, and credit-gated deltas.
#[derive(Debug, Default)]
pub struct DeterministicRunner;

impl RunExecutor for DeterministicRunner {
    fn execute_run<'a>(
        &'a self,
        run_id: RunId,
        issue_id: IssueId,
        bot_id: BotId,
        prompt: String,
    ) -> Pin<Box<dyn Future<Output = RunExecutionOutput> + Send + 'a>> {
        Box::pin(async move {
            RunExecutionOutput {
                log_lines: vec![
                    (
                        "stdout".to_owned(),
                        format!("started run {run_id} for issue {issue_id} (bot {bot_id})"),
                    ),
                    ("stdout".to_owned(), format!("prompt_len={}", prompt.len())),
                    (
                        "stdout".to_owned(),
                        "completed deterministically".to_owned(),
                    ),
                ],
                summary_delta_chunks: vec!["Completed ".to_owned(), "run.".to_owned()],
                succeeded: true,
            }
        })
    }
}
