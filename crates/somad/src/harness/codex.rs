//! `Codex` (`codex`) headless JSONL adapter and shared JSONL subprocess runner.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::config::HarnessPermissionMode;

use super::{
    CancellationToken, HarnessAdapter, HarnessError, HarnessEvent, HarnessKind,
    HarnessPermissionMediator, HarnessTurnOutcome, HarnessTurnRequest, HarnessUsage,
    build_harness_command, effective_permission_mode, emit_log_with_env, format_spawn_error,
    terminate_process_group,
};

#[derive(Debug, Default)]
pub struct CodexAdapter;

impl HarnessAdapter for CodexAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Codex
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
            let bin = req.profile.effective_bin("codex");
            let mut args = vec![
                "exec".to_owned(),
                "--json".to_owned(),
                "--color".to_owned(),
                "never".to_owned(),
                "--skip-git-repo-check".to_owned(),
                "-C".to_owned(),
                req.cwd.to_string_lossy().to_string(),
            ];
            if let Some(ref model) = req.profile.model {
                args.push("--model".to_owned());
                args.push(model.clone());
            }
            if let Some(ref effort) = req.profile.effort {
                args.push("--effort".to_owned());
                args.push(effort.clone());
            }
            let sandbox = match eff_mode {
                HarnessPermissionMode::ReadOnly | HarnessPermissionMode::Mediate => "read-only",
                HarnessPermissionMode::AcceptEdits | HarnessPermissionMode::Auto => {
                    "workspace-write"
                }
            };
            args.push("--sandbox".to_owned());
            args.push(sandbox.to_owned());
            if eff_mode == HarnessPermissionMode::Auto {
                args.push("--approve-for-me".to_owned());
            }
            args.extend(req.profile.extra_args.clone());
            if let Some(ref sid) = req.resume_session_id {
                args.push("resume".to_owned());
                args.push(sid.clone());
            }
            args.push("-".to_owned());

            let prompt = req.prompt.clone();
            run_jsonl_subprocess(&bin, &args, Some(&prompt), req, sink, cancel).await
        })
    }
}

/// Shared headless JSONL/stream-JSON subprocess runner used by external CLI adapters.
#[allow(clippy::too_many_lines)]
pub(crate) async fn run_jsonl_subprocess(
    bin: &Path,
    args: &[String],
    stdin_prompt: Option<&str>,
    req: HarnessTurnRequest,
    sink: mpsc::Sender<HarnessEvent>,
    cancel: CancellationToken,
) -> Result<HarnessTurnOutcome, HarnessError> {
    let started = Instant::now();
    let mut cmd = build_harness_command(bin, &req.cwd, &req.profile.env);
    if let Some(ref prepend_args) = req.profile.args {
        cmd.args(prepend_args);
    }
    cmd.args(args)
        .stdin(if stdin_prompt.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format_spawn_error(bin, &req.bot_slug, &e, &req.profile.env))?;

    if let Some(prompt) = stdin_prompt
        && let Some(mut stdin) = child.stdin.take()
    {
        let bytes = prompt.as_bytes().to_vec();
        tokio::spawn(async move {
            let _ = stdin.write_all(&bytes).await;
            let _ = stdin.shutdown().await;
        });
    }

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| HarnessError::Protocol("missing child stdout".to_owned()))?;
    let stderr_task = child.stderr.take().map(|stderr| {
        let sink_err = sink.clone();
        let env_for_err = req.profile.env.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !line.trim().is_empty() {
                    emit_log_with_env(&sink_err, "stderr", &line, &env_for_err).await;
                }
            }
        })
    });

    let mut reader = BufReader::new(stdout).lines();
    let mut session_id: Option<String> = req.resume_session_id.clone();
    let mut reply_text = String::new();
    let mut usage = HarnessUsage {
        num_turns: 1,
        model: req.profile.model.clone(),
        ..HarnessUsage::default()
    };
    let mut cancelled = false;
    let mut succeeded = true;
    let mut exit_reason = "completed".to_owned();

    loop {
        tokio::select! {
            () = cancel.cancelled() => {
                cancelled = true;
                succeeded = false;
                "cancelled".clone_into(&mut exit_reason);
                break;
            }
            line_res = reader.next_line() => {
                match line_res {
                    Ok(Some(line)) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                            reply_text.push_str(trimmed);
                            reply_text.push('\n');
                            let _ = sink.send(HarnessEvent::TextDelta {
                                text: format!("{trimmed}\n"),
                            }).await;
                            continue;
                        };

                        if session_id.is_none()
                            && let Some(sid) = extract_session_id(&val)
                        {
                            session_id = Some(sid.clone());
                            let _ = sink.send(HarnessEvent::SessionEstablished {
                                external_session_id: sid,
                            }).await;
                        }
                        if let Some(text) = extract_text_delta(&val) {
                            reply_text.push_str(&text);
                            let _ = sink.send(HarnessEvent::TextDelta { text }).await;
                        }
                        if let Some((call_id, name, kind, status)) = extract_tool_activity(&val) {
                            let _ = sink.send(HarnessEvent::ToolActivity {
                                call_id: call_id.clone(),
                                name: name.clone(),
                                kind: kind.clone(),
                                status: status.clone(),
                            }).await;
                            if !call_id.is_empty() {
                                let mut attrs = std::collections::BTreeMap::new();
                                attrs.insert(
                                    "gen_ai.tool.call.id".to_owned(),
                                    Value::String(call_id.clone()),
                                );
                                attrs.insert(
                                    "gen_ai.tool.name".to_owned(),
                                    Value::String(name.clone()),
                                );
                                attrs.insert(
                                    "soma.tool.kind".to_owned(),
                                    Value::String(kind),
                                );
                                let ty = val.get("type").and_then(Value::as_str).unwrap_or("");
                                if ty == "tool_use"
                                    || ty == "tool_call"
                                    || matches!(status.as_str(), "completed" | "failed" | "cancelled")
                                {
                                    let _ = sink.send(HarnessEvent::TraceObservation(
                                        super::TraceObservation::StepStart {
                                            source_event_id: Some(format!("jsonl:{call_id}:start")),
                                            native_call_id: call_id.clone(),
                                            parent_native_call_id: None,
                                            kind: synapse::somad::TraceStepKind::Tool,
                                            name: name.clone(),
                                            content_type: synapse::somad::TraceContentType::ApplicationJson,
                                            attributes: attrs.clone(),
                                        },
                                    )).await;
                                }
                                let explicit_src_id = val
                                    .get("source_event_id")
                                    .or_else(|| val.get("event_id"))
                                    .and_then(Value::as_str);
                                if let Some(raw_in) = val.get("input").or_else(|| val.get("arguments"))
                                    && !raw_in.is_null()
                                {
                                    let data = serde_json::to_string(raw_in).unwrap_or_default();
                                    if !data.is_empty() {
                                        let _ = sink.send(HarnessEvent::TraceObservation(
                                            super::TraceObservation::StepChunk {
                                                source_event_id: explicit_src_id
                                                    .map(|s| format!("jsonl:{s}:in")),
                                                native_call_id: call_id.clone(),
                                                field: synapse::somad::TracePayloadField::Input,
                                                content_type: synapse::somad::TraceContentType::ApplicationJson,
                                                data,
                                            },
                                        )).await;
                                    }
                                }
                                if let Some(raw_out) = val
                                    .get("output")
                                    .or_else(|| val.get("result"))
                                    .or_else(|| val.get("content"))
                                    && !raw_out.is_null()
                                {
                                    let (ct, data) = if let Some(s) = raw_out.as_str() {
                                        (synapse::somad::TraceContentType::TextPlain, s.to_owned())
                                    } else {
                                        (
                                            synapse::somad::TraceContentType::ApplicationJson,
                                            serde_json::to_string(raw_out).unwrap_or_default(),
                                        )
                                    };
                                    if !data.is_empty() {
                                        let _ = sink.send(HarnessEvent::TraceObservation(
                                            super::TraceObservation::StepChunk {
                                                source_event_id: explicit_src_id
                                                    .map(|s| format!("jsonl:{s}:out")),
                                                native_call_id: call_id.clone(),
                                                field: synapse::somad::TracePayloadField::Result,
                                                content_type: ct,
                                                data,
                                            },
                                        )).await;
                                    }
                                }
                                if matches!(status.as_str(), "completed" | "failed" | "cancelled") {
                                    let step_status = match status.as_str() {
                                        "failed" => synapse::somad::TraceStepStatus::Failed,
                                        "cancelled" => synapse::somad::TraceStepStatus::Cancelled,
                                        _ => synapse::somad::TraceStepStatus::Succeeded,
                                    };
                                    let _ = sink.send(HarnessEvent::TraceObservation(
                                        super::TraceObservation::StepFinish {
                                            source_event_id: Some(format!("jsonl:{call_id}:finish")),
                                            native_call_id: call_id,
                                            status: step_status,
                                            attributes: attrs,
                                            usage: None,
                                            counters: None,
                                        },
                                    )).await;
                                }
                            }
                        }
                        extract_usage(&val, &mut usage);
                        let u = val.get("usage").unwrap_or(&val);
                        let ti = u
                            .get("input_tokens")
                            .or_else(|| u.get("inputTokens"))
                            .and_then(Value::as_u64);
                        let to = u
                            .get("output_tokens")
                            .or_else(|| u.get("outputTokens"))
                            .and_then(Value::as_u64);
                        let tc = u
                            .get("cached_input_tokens")
                            .or_else(|| u.get("cache_read_input_tokens"))
                            .or_else(|| u.get("cachedInputTokens"))
                            .and_then(Value::as_u64);
                        let cost_usd_micros = val
                            .get("total_cost_usd")
                            .or_else(|| u.get("cost_usd"))
                            .or_else(|| u.get("costUsd"))
                            .and_then(Value::as_f64)
                            .filter(|usd| usd.is_finite() && *usd >= 0.0)
                            .map(|usd| {
                                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                                {
                                    (usd * 1_000_000.0).round() as u64
                                }
                            });
                        if ti.is_some()
                            || to.is_some()
                            || tc.is_some()
                            || cost_usd_micros.is_some()
                        {
                            let mut attrs = std::collections::BTreeMap::new();
                            attrs.insert(
                                "gen_ai.operation.name".to_owned(),
                                Value::String("chat".to_owned()),
                            );
                            if let Some(v) = ti {
                                attrs.insert(
                                    "gen_ai.usage.input_tokens".to_owned(),
                                    serde_json::json!(v),
                                );
                            }
                            if let Some(v) = to {
                                attrs.insert(
                                    "gen_ai.usage.output_tokens".to_owned(),
                                    serde_json::json!(v),
                                );
                            }
                            if let Some(v) = tc {
                                attrs.insert(
                                    "gen_ai.usage.cache_read.input_tokens".to_owned(),
                                    serde_json::json!(v),
                                );
                            }
                            let _ = sink
                                .send(HarnessEvent::TraceObservation(
                                    super::TraceObservation::StepStart {
                                        source_event_id: Some("model:usage:start".to_owned()),
                                        native_call_id: "model:usage".to_owned(),
                                        parent_native_call_id: None,
                                        kind: synapse::somad::TraceStepKind::Model,
                                        name: "model_turn".to_owned(),
                                        content_type:
                                            synapse::somad::TraceContentType::ApplicationJson,
                                        attributes: attrs.clone(),
                                    },
                                ))
                                .await;
                            let _ = sink
                                .send(HarnessEvent::TraceObservation(
                                    super::TraceObservation::StepFinish {
                                        source_event_id: None,
                                        native_call_id: "model:usage".to_owned(),
                                        status: synapse::somad::TraceStepStatus::Succeeded,
                                        attributes: attrs,
                                        usage: Some(crate::observability::StepUsageMetrics {
                                            tokens_in: ti,
                                            tokens_out: to,
                                            tokens_cached: tc,
                                            cost_usd_micros,
                                            billable: true,
                                        }),
                                        counters: None,
                                    },
                                ))
                                .await;
                        }
                        if val.get("is_error").and_then(Value::as_bool) == Some(true)
                            || val.get("type").and_then(Value::as_str) == Some("error")
                        {
                            succeeded = false;
                            exit_reason = val
                                .get("error")
                                .or_else(|| val.get("message"))
                                .and_then(Value::as_str)
                                .unwrap_or("harness reported error")
                                .to_owned();
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        succeeded = false;
                        exit_reason = e.to_string();
                        break;
                    }
                }
            }
        }
    }

    if cancelled {
        terminate_process_group(&mut child).await;
    } else {
        match tokio::time::timeout(std::time::Duration::from_millis(500), child.wait()).await {
            Ok(Ok(s)) if !s.success() && succeeded => {
                succeeded = false;
                exit_reason = format!("exit status {s}");
            }
            Err(_) => terminate_process_group(&mut child).await,
            _ => {}
        }
    }

    if let Some(task) = stderr_task {
        task.abort();
    }
    usage.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let _ = sink.send(HarnessEvent::Usage(usage.clone())).await;

    Ok(HarnessTurnOutcome {
        succeeded,
        cancelled,
        external_session_id: session_id,
        reply_text,
        usage,
        exit_reason,
    })
}

fn extract_session_id(val: &Value) -> Option<String> {
    for key in [
        "session_id",
        "sessionId",
        "sessionID",
        "thread_id",
        "threadId",
    ] {
        if let Some(s) = val.get(key).and_then(Value::as_str)
            && !s.is_empty()
        {
            return Some(s.to_owned());
        }
    }
    if let Some(part) = val.get("part")
        && let Some(s) = part.get("sessionID").and_then(Value::as_str)
    {
        return Some(s.to_owned());
    }
    None
}

fn extract_text_delta(val: &Value) -> Option<String> {
    let ty = val.get("type").and_then(Value::as_str).unwrap_or("");
    // Claude stream_event content_block_delta
    if ty == "stream_event"
        && let Some(text) = val
            .get("event")
            .and_then(|e| e.get("delta"))
            .and_then(|d| d.get("text"))
            .and_then(Value::as_str)
    {
        return Some(text.to_owned());
    }
    // Codex item.completed agent_message
    if ty == "item.completed"
        && let Some(item) = val.get("item")
        && item.get("type").and_then(Value::as_str) == Some("agent_message")
        && let Some(text) = item.get("text").and_then(Value::as_str)
    {
        return Some(text.to_owned());
    }
    // OpenCode part.text
    if ty == "text"
        && let Some(text) = val
            .get("part")
            .and_then(|p| p.get("text"))
            .and_then(Value::as_str)
    {
        return Some(text.to_owned());
    }
    // Generic delta/content/text
    if matches!(ty, "delta" | "assistant_delta" | "text_delta" | "message")
        && let Some(text) = val
            .get("delta")
            .or_else(|| val.get("text"))
            .or_else(|| val.get("content"))
            .and_then(Value::as_str)
    {
        return Some(text.to_owned());
    }
    None
}

fn extract_tool_activity(val: &Value) -> Option<(String, String, String, String)> {
    let ty = val.get("type").and_then(Value::as_str).unwrap_or("");
    if !matches!(ty, "tool_use" | "tool_call" | "tool_call_update") {
        return None;
    }
    let call_id = val
        .get("id")
        .or_else(|| val.get("call_id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let name = val
        .get("name")
        .or_else(|| val.get("tool"))
        .and_then(Value::as_str)
        .unwrap_or("tool")
        .to_owned();
    let kind = val
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("tool")
        .to_owned();
    let status = val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("running")
        .to_owned();
    Some((call_id, name, kind, status))
}

fn extract_usage(val: &Value, usage: &mut HarnessUsage) {
    let u = val.get("usage").unwrap_or(val);
    if let Some(v) = u
        .get("input_tokens")
        .or_else(|| u.get("inputTokens"))
        .and_then(Value::as_u64)
    {
        usage.input_tokens = v;
    }
    if let Some(v) = u
        .get("output_tokens")
        .or_else(|| u.get("outputTokens"))
        .and_then(Value::as_u64)
    {
        usage.output_tokens = v;
    }
    if let Some(v) = u
        .get("cached_input_tokens")
        .or_else(|| u.get("cache_read_input_tokens"))
        .or_else(|| u.get("cachedInputTokens"))
        .and_then(Value::as_u64)
    {
        usage.cached_input_tokens = v;
    }
    if let Some(v) = u
        .get("total_tokens")
        .or_else(|| u.get("totalTokens"))
        .and_then(Value::as_u64)
    {
        usage.total_tokens = v;
    } else if usage.input_tokens + usage.output_tokens > 0 {
        usage.total_tokens = usage.input_tokens + usage.output_tokens;
    }
    if let Some(turns) = val.get("num_turns").and_then(Value::as_u64) {
        usage.num_turns = u32::try_from(turns).unwrap_or(u32::MAX);
    }
    if let Some(usd) = val
        .get("total_cost_usd")
        .or_else(|| u.get("cost_usd"))
        .or_else(|| u.get("costUsd"))
        .and_then(Value::as_f64)
        && usd.is_finite()
        && usd >= 0.0
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            usage.cost_usd_micros = Some((usd * 1_000_000.0).round() as u64);
        }
    }
}
