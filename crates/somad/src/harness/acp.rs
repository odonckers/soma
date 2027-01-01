//! Shared JSON-RPC 2.0 ACP (Agent Client Protocol) stdio driver.
//!
//! Supports `initialize`, `session/new`, `session/resume` (or `session/load` fallback),
//! `session/prompt`, live `session/update` text/tool/usage notifications, interactive
//! `session/request_permission` mediation, and `session/cancel` + process-group termination.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use super::{
    CancellationToken, HarnessError, HarnessEvent, HarnessPermissionMediator, HarnessTurnOutcome,
    HarnessTurnRequest, HarnessUsage, PermissionDecision, PermissionOption, PermissionRequest,
    build_harness_command, emit_log_with_env, format_spawn_error, terminate_process_group,
};

/// Executes a single turn against an ACP stdio subprocess.
#[allow(clippy::too_many_lines)]
pub async fn run_acp_turn(
    bin: &Path,
    args: &[String],
    req: HarnessTurnRequest,
    sink: mpsc::Sender<HarnessEvent>,
    mediator: Arc<dyn HarnessPermissionMediator>,
    cancel: CancellationToken,
) -> Result<HarnessTurnOutcome, HarnessError> {
    let started = Instant::now();
    let mut cmd = build_harness_command(bin, &req.cwd, &req.profile.env);
    if let Some(ref prepend_args) = req.profile.args {
        cmd.args(prepend_args);
    }
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format_spawn_error(bin, &req.bot_slug, &e, &req.profile.env))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| HarnessError::Protocol("missing child stdin".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| HarnessError::Protocol("missing child stdout".to_owned()))?;
    let stderr = child.stderr.take();

    let stderr_task = stderr.map(|err_pipe| {
        let sink_err = sink.clone();
        let env_for_err = req.profile.env.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err_pipe).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !line.trim().is_empty() {
                    emit_log_with_env(&sink_err, "stderr", &line, &env_for_err).await;
                }
            }
        })
    });

    let mut reader = BufReader::new(stdout).lines();
    let result = run_acp_session(
        &mut reader,
        &mut stdin,
        &req,
        &sink,
        &mediator,
        &cancel,
        started,
    )
    .await;

    drop(stdin);
    if let Some(task) = stderr_task {
        task.abort();
    }
    match result {
        Ok((session_id, reply_text, mut usage, mut succeeded, cancelled, mut exit_reason)) => {
            if cancelled {
                terminate_process_group(&mut child).await;
            } else {
                let status =
                    tokio::time::timeout(std::time::Duration::from_millis(500), child.wait()).await;
                match status {
                    Ok(Ok(s)) if !s.success() && succeeded => {
                        succeeded = false;
                        exit_reason = format!("exit status {s}");
                    }
                    Err(_) => terminate_process_group(&mut child).await,
                    _ => {}
                }
            }
            usage.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let _ = sink.send(HarnessEvent::Usage(usage.clone())).await;
            Ok(HarnessTurnOutcome {
                succeeded,
                cancelled,
                external_session_id: Some(session_id),
                reply_text,
                usage,
                exit_reason,
            })
        }
        Err(err) => {
            terminate_process_group(&mut child).await;
            Err(err)
        }
    }
}

type AcpSessionResult = (String, String, HarnessUsage, bool, bool, String);

#[allow(clippy::too_many_lines)]
async fn run_acp_session(
    reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    stdin: &mut tokio::process::ChildStdin,
    req: &HarnessTurnRequest,
    sink: &mpsc::Sender<HarnessEvent>,
    mediator: &Arc<dyn HarnessPermissionMediator>,
    cancel: &CancellationToken,
    _started: Instant,
) -> Result<AcpSessionResult, HarnessError> {
    let mut next_id = 1u64;

    // 1. initialize
    let init_id = next_id;
    next_id += 1;
    send_json_line_cancellable(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientInfo": {
                    "name": "somad",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "capabilities": {}
            }
        }),
        cancel,
    )
    .await?;
    let _ = wait_response(
        reader,
        stdin,
        init_id,
        sink,
        mediator,
        cancel,
        &req.profile.env,
    )
    .await?;

    // 2. session/resume (if binding provided) or session/new
    let cwd_str = req.cwd.to_string_lossy().to_string();
    let session_id = if let Some(ref resume_id) = req.resume_session_id {
        let res_id = next_id;
        next_id += 1;
        send_json_line_cancellable(
            stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": res_id,
                "method": "session/resume",
                "params": {
                    "sessionId": resume_id,
                    "cwd": cwd_str,
                }
            }),
            cancel,
        )
        .await?;
        let resp = wait_response(
            reader,
            stdin,
            res_id,
            sink,
            mediator,
            cancel,
            &req.profile.env,
        )
        .await;
        match resp {
            Ok(v) => v
                .get("result")
                .and_then(|r| r.get("sessionId"))
                .and_then(Value::as_str)
                .map_or_else(|| resume_id.clone(), str::to_owned),
            Err(HarnessError::Cancelled) => return Err(HarnessError::Cancelled),
            Err(_) => {
                let new_id = next_id;
                next_id += 1;
                send_json_line_cancellable(
                    stdin,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": new_id,
                        "method": "session/new",
                        "params": { "cwd": cwd_str, "mcpServers": [] }
                    }),
                    cancel,
                )
                .await?;
                let v = wait_response(
                    reader,
                    stdin,
                    new_id,
                    sink,
                    mediator,
                    cancel,
                    &req.profile.env,
                )
                .await?;
                v.get("result")
                    .and_then(|r| r.get("sessionId"))
                    .and_then(Value::as_str)
                    .unwrap_or("default")
                    .to_owned()
            }
        }
    } else {
        let new_id = next_id;
        next_id += 1;
        send_json_line_cancellable(
            stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": new_id,
                "method": "session/new",
                "params": { "cwd": cwd_str, "mcpServers": [] }
            }),
            cancel,
        )
        .await?;
        let v = wait_response(
            reader,
            stdin,
            new_id,
            sink,
            mediator,
            cancel,
            &req.profile.env,
        )
        .await?;
        v.get("result")
            .and_then(|r| r.get("sessionId"))
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_owned()
    };

    let _ = sink
        .send(HarnessEvent::SessionEstablished {
            external_session_id: session_id.clone(),
        })
        .await;

    // 3. session/prompt
    let prompt_id = next_id;
    send_json_line_cancellable(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": prompt_id,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": req.prompt }],
            }
        }),
        cancel,
    )
    .await?;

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
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    send_json_line(stdin, &json!({
                        "jsonrpc": "2.0",
                        "method": "session/cancel",
                        "params": { "sessionId": session_id }
                    })),
                ).await;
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
                            emit_log_with_env(sink, "stdout", trimmed, &req.profile.env).await;
                            continue;
                        };
                        if val.get("method").is_none()
                            && val.get("id").and_then(Value::as_u64) == Some(prompt_id)
                        {
                            if let Some(err) = val.get("error") {
                                succeeded = false;
                                exit_reason = err.to_string();
                            } else if let Some(res) = val.get("result") {
                                merge_usage(&mut usage, res);
                            }
                            break;
                        }
                        handle_server_message(&val, stdin, sink, mediator, cancel, &mut reply_text, &mut usage).await?;
                    }
                    Ok(None) => {
                        succeeded = false;
                        "EOF before session/prompt response".clone_into(&mut exit_reason);
                        break;
                    }
                    Err(e) => {
                        succeeded = false;
                        exit_reason = e.to_string();
                        break;
                    }
                }
            }
        }
    }

    Ok((
        session_id,
        reply_text,
        usage,
        succeeded,
        cancelled,
        exit_reason,
    ))
}

async fn wait_response(
    reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    stdin: &mut tokio::process::ChildStdin,
    expected_id: u64,
    sink: &mpsc::Sender<HarnessEvent>,
    mediator: &Arc<dyn HarnessPermissionMediator>,
    cancel: &CancellationToken,
    profile_env: &std::collections::BTreeMap<String, String>,
) -> Result<Value, HarnessError> {
    let mut dummy_reply = String::new();
    let mut dummy_usage = HarnessUsage::default();
    loop {
        tokio::select! {
            () = cancel.cancelled() => return Err(HarnessError::Cancelled),
            line = reader.next_line() => {
                let Some(line) = line? else {
                    return Err(HarnessError::Protocol(format!("EOF waiting for RPC response {expected_id}")));
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                    emit_log_with_env(sink, "stdout", trimmed, profile_env).await;
                    continue;
                };
                if val.get("method").is_none()
                    && val.get("id").and_then(Value::as_u64) == Some(expected_id)
                {
                    if let Some(err) = val.get("error") {
                        return Err(HarnessError::Protocol(err.to_string()));
                    }
                    return Ok(val);
                }
                handle_server_message(&val, stdin, sink, mediator, cancel, &mut dummy_reply, &mut dummy_usage).await?;
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_server_message(
    val: &Value,
    stdin: &mut tokio::process::ChildStdin,
    sink: &mpsc::Sender<HarnessEvent>,
    mediator: &Arc<dyn HarnessPermissionMediator>,
    cancel: &CancellationToken,
    reply_text: &mut String,
    usage: &mut HarnessUsage,
) -> Result<(), HarnessError> {
    let Some(method) = val.get("method").and_then(Value::as_str) else {
        return Ok(());
    };
    let params = val.get("params").unwrap_or(&Value::Null);
    match method {
        "session/update" => {
            let update = params.get("update").unwrap_or(params);
            let kind = update
                .get("sessionUpdate")
                .and_then(Value::as_str)
                .unwrap_or("");
            match kind {
                "agent_message_chunk" => {
                    if let Some(text) = update
                        .get("content")
                        .and_then(|c| c.get("text"))
                        .and_then(Value::as_str)
                    {
                        reply_text.push_str(text);
                        let _ = sink
                            .send(HarnessEvent::TextDelta {
                                text: text.to_owned(),
                            })
                            .await;
                    }
                }
                "tool_call" | "tool_call_update" => {
                    let call_id = update
                        .get("toolCallId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let name = update
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("tool")
                        .to_owned();
                    let tkind = update
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("other")
                        .to_owned();
                    let status = update
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("pending")
                        .to_owned();
                    let _ = sink
                        .send(HarnessEvent::ToolActivity {
                            call_id: call_id.clone(),
                            name: name.clone(),
                            kind: tkind.clone(),
                            status: status.clone(),
                        })
                        .await;
                    if !call_id.is_empty() {
                        let mut attrs = std::collections::BTreeMap::new();
                        attrs.insert(
                            "gen_ai.tool.call.id".to_owned(),
                            serde_json::Value::String(call_id.clone()),
                        );
                        attrs.insert(
                            "gen_ai.tool.name".to_owned(),
                            serde_json::Value::String(name.clone()),
                        );
                        attrs.insert(
                            "soma.tool.kind".to_owned(),
                            serde_json::Value::String(tkind),
                        );
                        if kind == "tool_call"
                            || matches!(status.as_str(), "completed" | "failed" | "cancelled")
                        {
                            let _ = sink
                                .send(HarnessEvent::TraceObservation(
                                    super::TraceObservation::StepStart {
                                        source_event_id: Some(format!("acp:{call_id}:start")),
                                        native_call_id: call_id.clone(),
                                        parent_native_call_id: None,
                                        kind: synapse::somad::TraceStepKind::Tool,
                                        name: name.clone(),
                                        content_type:
                                            synapse::somad::TraceContentType::ApplicationJson,
                                        attributes: attrs.clone(),
                                    },
                                ))
                                .await;
                        }
                        let explicit_src_id = update
                            .get("source_event_id")
                            .or_else(|| update.get("event_id"))
                            .and_then(Value::as_str);
                        if let Some(raw_in) = update.get("rawInput").or_else(|| update.get("input"))
                            && !raw_in.is_null()
                        {
                            let data = serde_json::to_string(raw_in).unwrap_or_default();
                            if !data.is_empty() {
                                let _ = sink
                                    .send(HarnessEvent::TraceObservation(
                                        super::TraceObservation::StepChunk {
                                            source_event_id: explicit_src_id
                                                .map(|s| format!("acp:{s}:in")),
                                            native_call_id: call_id.clone(),
                                            field: synapse::somad::TracePayloadField::Input,
                                            content_type:
                                                synapse::somad::TraceContentType::ApplicationJson,
                                            data,
                                        },
                                    ))
                                    .await;
                            }
                        }
                        if let Some(raw_out) = update
                            .get("rawOutput")
                            .or_else(|| update.get("output"))
                            .or_else(|| update.get("content"))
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
                                let _ = sink
                                    .send(HarnessEvent::TraceObservation(
                                        super::TraceObservation::StepChunk {
                                            source_event_id: explicit_src_id
                                                .map(|s| format!("acp:{s}:out")),
                                            native_call_id: call_id.clone(),
                                            field: synapse::somad::TracePayloadField::Result,
                                            content_type: ct,
                                            data,
                                        },
                                    ))
                                    .await;
                            }
                        }
                        if matches!(status.as_str(), "completed" | "failed" | "cancelled") {
                            let step_status = match status.as_str() {
                                "failed" => synapse::somad::TraceStepStatus::Failed,
                                "cancelled" => synapse::somad::TraceStepStatus::Cancelled,
                                _ => synapse::somad::TraceStepStatus::Succeeded,
                            };
                            let _ = sink
                                .send(HarnessEvent::TraceObservation(
                                    super::TraceObservation::StepFinish {
                                        source_event_id: Some(format!("acp:{call_id}:finish")),
                                        native_call_id: call_id,
                                        status: step_status,
                                        attributes: attrs,
                                        usage: None,
                                        counters: None,
                                    },
                                ))
                                .await;
                        }
                    }
                }
                _ => {
                    merge_usage(usage, update);
                }
            }
        }
        "session/request_permission" => {
            let req_id_val = val.get("id").cloned().unwrap_or(Value::Null);
            let tool_call = params.get("toolCall").unwrap_or(&Value::Null);
            let tool_name = tool_call
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_owned();
            let action = tool_call
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("execute")
                .to_owned();
            let is_mutating = !matches!(action.as_str(), "read" | "search" | "fetch" | "think");
            let options: Vec<PermissionOption> = params
                .get("options")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|o| {
                            Some(PermissionOption {
                                option_id: o.get("optionId")?.as_str()?.to_owned(),
                                name: o
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_owned(),
                                kind: o
                                    .get("kind")
                                    .and_then(Value::as_str)
                                    .unwrap_or("allow_once")
                                    .to_owned(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let perm_req = PermissionRequest {
                request_id: req_id_val.to_string(),
                tool_name: tool_name.clone(),
                action: action.clone(),
                summary: format!("{action}: {tool_name}"),
                options: options.clone(),
                is_mutating,
            };
            let decision = mediator.request_permission(perm_req, cancel.clone()).await;
            let outcome = match decision {
                PermissionDecision::Allow { option_id } => {
                    let chosen = option_id.or_else(|| {
                        options
                            .iter()
                            .find(|o| o.kind.starts_with("allow"))
                            .map(|o| o.option_id.clone())
                    });
                    if let Some(opt_id) = chosen {
                        json!({ "outcome": "selected", "optionId": opt_id })
                    } else {
                        json!({ "outcome": "cancelled" })
                    }
                }
                PermissionDecision::Deny { .. } => {
                    if let Some(reject) = options.iter().find(|o| o.kind.starts_with("reject")) {
                        json!({ "outcome": "selected", "optionId": reject.option_id })
                    } else {
                        json!({ "outcome": "cancelled" })
                    }
                }
                PermissionDecision::Cancelled => json!({ "outcome": "cancelled" }),
            };
            send_json_line(
                stdin,
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id_val,
                    "result": { "outcome": outcome }
                }),
            )
            .await?;
        }
        _ => {}
    }
    Ok(())
}

fn merge_usage(usage: &mut HarnessUsage, val: &Value) {
    let u = val.get("usage").unwrap_or(val);
    if let Some(v) = u
        .get("inputTokens")
        .or_else(|| u.get("input_tokens"))
        .and_then(Value::as_u64)
    {
        usage.input_tokens = v;
    }
    if let Some(v) = u
        .get("outputTokens")
        .or_else(|| u.get("output_tokens"))
        .and_then(Value::as_u64)
    {
        usage.output_tokens = v;
    }
    if let Some(v) = u
        .get("cachedInputTokens")
        .or_else(|| u.get("cached_input_tokens"))
        .and_then(Value::as_u64)
    {
        usage.cached_input_tokens = v;
    }
    if let Some(v) = u
        .get("totalTokens")
        .or_else(|| u.get("total_tokens"))
        .and_then(Value::as_u64)
    {
        usage.total_tokens = v;
    } else if usage.input_tokens + usage.output_tokens > 0 {
        usage.total_tokens = usage.input_tokens + usage.output_tokens;
    }
    if let Some(usd) = u
        .get("costUsd")
        .or_else(|| u.get("total_cost_usd"))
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

async fn send_json_line_cancellable(
    stdin: &mut tokio::process::ChildStdin,
    val: &Value,
    cancel: &CancellationToken,
) -> Result<(), HarnessError> {
    tokio::select! {
        () = cancel.cancelled() => Err(HarnessError::Cancelled),
        res = send_json_line(stdin, val) => res,
    }
}

async fn send_json_line(
    stdin: &mut tokio::process::ChildStdin,
    val: &Value,
) -> Result<(), HarnessError> {
    let mut line = serde_json::to_vec(val).map_err(|e| HarnessError::Protocol(e.to_string()))?;
    line.push(b'\n');
    stdin.write_all(&line).await?;
    stdin.flush().await?;
    Ok(())
}
