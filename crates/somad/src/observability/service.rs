#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::if_not_else,
    clippy::cast_possible_truncation,
    clippy::needless_continue
)]

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use synapse::envelopes::ResponseEnvelope;
use synapse::framing::MAX_FRAME_BYTES;
use synapse::ids::{HostId, RequestId, RunId};
use synapse::somad::{
    CostStatusWire, HistoryVisibilityMode, RoutingReceiptStatus, RoutingReceiptTraceResolution,
    RunTraceSpan, RunTraceSummary, SessionKind, SomadResponse, SomadServerFrame, TraceCoverage,
    TracePayloadField, TraceRunStatus, TraceStepKind, TraceStepStatus,
};
use uuid::Uuid;

use crate::authz::AuthPrincipal;
use crate::config::BotCapTier;
use crate::fs_util::hex_encode;
use crate::observability::{
    CursorPayload, MAX_LIST_PAGE_ENTRIES, MAX_PAYLOAD_PAGE_BYTES, RunTraceState, TraceError,
    TraceProvenance, decode_cursor, encode_cursor, hash_strings, slice_payload_page,
};
use crate::server::{ConnectionContext, SomadNode};

/// Evaluates all-or-nothing §6.2–§6.3 access for a run trace and all its provenance sources.
///
/// Any denied or unknown check returns uniform `ErrorCode::NotFound`.
pub async fn authorize_trace_access(
    node: &SomadNode,
    ctx: &ConnectionContext,
    profile_id: Uuid,
    target_host_id: HostId,
    provenance: &TraceProvenance,
) -> Result<BTreeMap<HostId, u64>, TraceError> {
    let policy = node.policy.read().await.clone();
    let local_host_id = HostId::from_uuid(policy.host_id);
    if target_host_id != local_host_id {
        return Err(TraceError::not_found());
    }
    let actor = AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid);

    // Check active profile visibility & host/vault ceiling from live_config.
    let profile_vault_ceiling: Option<BTreeSet<String>> = {
        let cfg = node.live_config.read().await;
        let found = cfg
            .profiles
            .iter()
            .find(|(slug, p)| {
                p.id.unwrap_or_else(|| crate::config::derive_profile_id(cfg.host.id, slug))
                    == profile_id
            })
            .map(|(_, p)| p);
        if let Some(prof) = found {
            if let Some(allowed_hosts) = &prof.allowed_hosts
                && !allowed_hosts.is_empty()
                && !allowed_hosts.contains(&policy.host_id)
            {
                return Err(TraceError::not_found());
            }
            if !prof.vault_ceiling.is_empty() {
                Some(prof.vault_ceiling.keys().cloned().collect())
            } else {
                prof.allowed_vaults
                    .as_ref()
                    .map(|vs| vs.iter().cloned().collect())
            }
        } else if profile_id != Uuid::nil() && !cfg.profiles.is_empty() {
            // Unknown non-nil profile fails closed when profiles are configured.
            return Err(TraceError::not_found());
        } else {
            None
        }
    };

    // If the trace is pinned to a different profile, deny uniformly.
    if let Some(trace_profile_id) = provenance.profile_id
        && profile_id != Uuid::nil()
        && trace_profile_id != profile_id
    {
        return Err(TraceError::not_found());
    }

    let is_owner = node
        .owner
        .as_ref()
        .is_some_and(|o| o.owner_id == ctx.principal_uuid);
    let actor_id_str = ctx.principal_id.clone();

    // Check delegation / viewer intersection: caller must be owner or explicitly in viewers.
    if !is_owner && !provenance.viewers.is_empty() && !provenance.viewers.contains(&actor_id_str) {
        return Err(TraceError::not_found());
    }
    if !is_owner
        && !provenance.delegators.is_empty()
        && !provenance.delegators.contains(&actor_id_str)
        && !provenance.viewers.contains(&actor_id_str)
    {
        return Err(TraceError::not_found());
    }

    // Check bot capability tier (>= Observe) if bound to a bot.
    if let Some(bot_id) = provenance.bot_id
        && let Some((slug, _)) = policy
            .bots_by_slug
            .iter()
            .find(|(_, b)| b.id == bot_id.as_uuid())
        && !is_owner
        && policy.grant_tier(&actor, slug) < BotCapTier::Observe
    {
        return Err(TraceError::not_found());
    }

    // Check workspace / project visibility.
    if let (Some(ws_id), Some(proj_id)) = (provenance.workspace_id, provenance.project_id)
        && !policy.can_view_project(ws_id, proj_id, &actor, &ctx.delegators)
    {
        return Err(TraceError::not_found());
    }

    // Check GroupRoom membership & `from_join` boundary (`ADR-0013`).
    {
        let store = node.store.read().await;
        if let Some(thread_id) = provenance.thread_id
            && let Some(session) = store.state().sessions.get(&thread_id)
            && let SessionKind::GroupRoom {
                human_members,
                history_visibility,
                ..
            } = &session.kind
            && !is_owner
        {
            let member = human_members
                .iter()
                .find(|m| m.principal.id == ctx.principal_uuid);
            let Some(member) = member else {
                return Err(TraceError::not_found());
            };
            if *history_visibility == HistoryVisibilityMode::FromJoin
                && let Some(turn_seq) = provenance.turn_sequence
                && turn_seq < member.join_sequence
            {
                return Err(TraceError::not_found());
            }
        }
    }

    // Check every Vault touched by the trace against ProfileVaultCeiling and policy.
    for vault_id in &provenance.source_vaults {
        if let Some(ceiling) = &profile_vault_ceiling
            && !ceiling.contains(vault_id)
        {
            return Err(TraceError::not_found());
        }
        if !is_owner && !vault_id.is_empty() {
            let allowed = policy
                .vault_grants
                .iter()
                .any(|(p, vs, _)| p.contains(&actor) && vs.iter().any(|v| v == vault_id));
            if !allowed {
                return Err(TraceError::not_found());
            }
        }
    }

    let epoch = node.epoch_store.lock().await.generation();
    let mut evaluated_epochs = BTreeMap::new();
    evaluated_epochs.insert(local_host_id, epoch);
    Ok(evaluated_epochs)
}

fn params_hash(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update((p.len() as u64).to_be_bytes());
        hasher.update(p.as_bytes());
    }
    hex_encode(&hasher.finalize()[..16])
}

fn expired_summary(status: TraceRunStatus) -> RunTraceSummary {
    RunTraceSummary {
        summary_revision: 1,
        coverage: TraceCoverage::Unavailable,
        otlp_export_coverage: None,
        status,
        total_ms: None,
        model_ms: None,
        tools_ms: None,
        slowest_step_id: None,
        step_count: 0,
        files_changed: None,
        lines_added: None,
        lines_removed: None,
        commands_count: None,
        tokens_in: None,
        tokens_out: None,
        tokens_cached: None,
        total_tokens: None,
        cached_percent: None,
        cost_status: CostStatusWire::Unreported,
        cost_usd: None,
    }
}

async fn load_authorized_state(
    node: &SomadNode,
    ctx: &ConnectionContext,
    profile_id: Uuid,
    target_host_id: HostId,
    run_id: RunId,
) -> Result<(Option<RunTraceState>, BTreeMap<HostId, u64>), TraceError> {
    if let Some(state) = node.trace_journal.get_state(run_id).await {
        let epochs =
            authorize_trace_access(node, ctx, profile_id, target_host_id, &state.provenance)
                .await?;
        return Ok((Some(state), epochs));
    }
    if let Some((prov, _trace_id, _gen)) = node.trace_journal.get_expired_tombstone(run_id).await {
        let epochs = authorize_trace_access(node, ctx, profile_id, target_host_id, &prov).await?;
        return Ok((None, epochs));
    }
    Err(TraceError::not_found())
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_get_run_trace(
    node: &SomadNode,
    ctx: &ConnectionContext,
    req_id: RequestId,
    profile_id: Uuid,
    target_host_id: HostId,
    run_id: RunId,
    selection_generation: u64,
    anchor_step_id: Option<Uuid>,
    expected_through_run_seq: Option<u64>,
    cursor: Option<String>,
) -> Result<SomadResponse, TraceError> {
    let (maybe_state, evaluated_epochs) =
        load_authorized_state(node, ctx, profile_id, target_host_id, run_id).await?;
    let ret_gen = node.trace_journal.retention_generation().await;

    let Some(state) = maybe_state else {
        if expected_through_run_seq.is_some() || cursor.is_some() {
            return Err(TraceError::conflict("trace expired during paging"));
        }
        return Ok(SomadResponse::RunTrace {
            profile_id,
            target_host_id,
            run_id,
            selection_generation,
            through_run_seq: 0,
            summary: expired_summary(TraceRunStatus::Expired),
            retention: node.trace_journal.retention_info(true).await,
            spans: Vec::new(),
            prev_cursor: None,
            next_cursor: None,
            evaluated_epochs,
        });
    };

    if let Some(exp) = expected_through_run_seq
        && exp != state.through_run_seq
    {
        return Err(TraceError::conflict("through_run_seq watermark mismatch"));
    }

    let delegators_h = hash_strings(&state.provenance.delegators);
    let anchor_str = anchor_step_id.map(|u| u.to_string()).unwrap_or_default();
    let ph = params_hash(&[&anchor_str]);
    let all_spans = state.spans_in_order();

    let (start_idx, through_seq) = if let Some(tok) = cursor.as_deref() {
        let decoded = decode_cursor(
            node.trace_journal.cursor_key(),
            tok,
            &ctx.principal_id,
            &delegators_h,
            profile_id,
            target_host_id,
            run_id,
            "get_run_trace",
            &ph,
            ret_gen,
        )?;
        if decoded.through_run_seq != state.through_run_seq {
            return Err(TraceError::conflict("trace snapshot watermark advanced"));
        }
        (decoded.index.min(all_spans.len()), decoded.through_run_seq)
    } else if let Some(anchor) = anchor_step_id {
        let pos = all_spans
            .iter()
            .position(|s| s.step_id == anchor)
            .ok_or_else(TraceError::not_found)?;
        let half = MAX_LIST_PAGE_ENTRIES / 2;
        (pos.saturating_sub(half), state.through_run_seq)
    } else {
        (0, state.through_run_seq)
    };

    let summary = state.build_summary();
    let retention = node.trace_journal.retention_info(false).await;
    let mut page_len = MAX_LIST_PAGE_ENTRIES.min(all_spans.len().saturating_sub(start_idx));

    loop {
        let page: Vec<RunTraceSpan> = all_spans[start_idx..start_idx + page_len].to_vec();
        let prev_cursor = (start_idx > 0).then(|| {
            encode_cursor(
                node.trace_journal.cursor_key(),
                &CursorPayload {
                    principal_id: ctx.principal_id.clone(),
                    delegators_hash: delegators_h.clone(),
                    profile_id,
                    target_host_id,
                    run_id,
                    method: "get_run_trace".to_owned(),
                    params_hash: ph.clone(),
                    through_run_seq: through_seq,
                    retention_generation: ret_gen,
                    direction: "prev".to_owned(),
                    index: start_idx.saturating_sub(MAX_LIST_PAGE_ENTRIES),
                },
            )
        });
        let next_cursor = (start_idx + page_len < all_spans.len()).then(|| {
            encode_cursor(
                node.trace_journal.cursor_key(),
                &CursorPayload {
                    principal_id: ctx.principal_id.clone(),
                    delegators_hash: delegators_h.clone(),
                    profile_id,
                    target_host_id,
                    run_id,
                    method: "get_run_trace".to_owned(),
                    params_hash: ph.clone(),
                    through_run_seq: through_seq,
                    retention_generation: ret_gen,
                    direction: "next".to_owned(),
                    index: start_idx + page_len,
                },
            )
        });
        let resp = SomadResponse::RunTrace {
            profile_id,
            target_host_id,
            run_id,
            selection_generation,
            through_run_seq: through_seq,
            summary: summary.clone(),
            retention: retention.clone(),
            spans: page,
            prev_cursor,
            next_cursor,
            evaluated_epochs: evaluated_epochs.clone(),
        };
        if frame_fits_limit(req_id, &resp) {
            return Ok(resp);
        }
        if page_len <= 1 {
            return Err(TraceError::frame_too_large(
                "single trace span exceeds active frame limit",
            ));
        }
        page_len /= 2;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_get_run_step_payload(
    node: &SomadNode,
    ctx: &ConnectionContext,
    req_id: RequestId,
    profile_id: Uuid,
    target_host_id: HostId,
    run_id: RunId,
    selection_generation: u64,
    step_id: Uuid,
    field: TracePayloadField,
    start_byte: Option<u64>,
    expected_through_run_seq: Option<u64>,
    cursor: Option<String>,
) -> Result<SomadResponse, TraceError> {
    let (maybe_state, evaluated_epochs) =
        load_authorized_state(node, ctx, profile_id, target_host_id, run_id).await?;
    let ret_gen = node.trace_journal.retention_generation().await;
    let Some(state) = maybe_state else {
        return Err(TraceError::conflict("trace expired"));
    };
    if let Some(exp) = expected_through_run_seq
        && exp != state.through_run_seq
    {
        return Err(TraceError::conflict("through_run_seq watermark mismatch"));
    }
    let (content_type, complete, text) = state
        .get_field_payload(step_id, field)
        .ok_or_else(TraceError::not_found)?;
    let delegators_h = hash_strings(&state.provenance.delegators);
    let field_name = match field {
        TracePayloadField::Input => "input",
        TracePayloadField::Result => "result",
    };
    let step_str = step_id.to_string();
    let ph = params_hash(&[&step_str, field_name]);

    let requested_offset = if let Some(tok) = cursor.as_deref() {
        let decoded = decode_cursor(
            node.trace_journal.cursor_key(),
            tok,
            &ctx.principal_id,
            &delegators_h,
            profile_id,
            target_host_id,
            run_id,
            "get_run_step_payload",
            &ph,
            ret_gen,
        )?;
        if decoded.through_run_seq != state.through_run_seq {
            return Err(TraceError::conflict("trace snapshot watermark advanced"));
        }
        decoded.index
    } else {
        start_byte.unwrap_or(0) as usize
    };

    let mut page_cap = MAX_PAYLOAD_PAGE_BYTES;
    loop {
        let (byte_offset, data, next_off) = slice_payload_page(text, requested_offset, page_cap);
        if data.is_empty() && requested_offset < text.len() {
            return Err(TraceError::frame_too_large(
                "single UTF-8 scalar exceeds frame budget",
            ));
        }
        let next_cursor = next_off.map(|idx| {
            encode_cursor(
                node.trace_journal.cursor_key(),
                &CursorPayload {
                    principal_id: ctx.principal_id.clone(),
                    delegators_hash: delegators_h.clone(),
                    profile_id,
                    target_host_id,
                    run_id,
                    method: "get_run_step_payload".to_owned(),
                    params_hash: ph.clone(),
                    through_run_seq: state.through_run_seq,
                    retention_generation: ret_gen,
                    direction: "next".to_owned(),
                    index: idx,
                },
            )
        });
        let resp = SomadResponse::RunStepPayload {
            profile_id,
            target_host_id,
            run_id,
            selection_generation,
            step_id,
            field,
            content_type,
            through_run_seq: state.through_run_seq,
            byte_offset: byte_offset as u64,
            total_byte_length: text.len() as u64,
            data,
            complete,
            next_cursor,
            evaluated_epochs: evaluated_epochs.clone(),
        };
        if frame_fits_limit(req_id, &resp) {
            return Ok(resp);
        }
        if page_cap <= 4 {
            return Err(TraceError::frame_too_large(
                "single UTF-8 scalar exceeds active frame limit",
            ));
        }
        page_cap /= 2;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_search_run_trace(
    node: &SomadNode,
    ctx: &ConnectionContext,
    req_id: RequestId,
    profile_id: Uuid,
    target_host_id: HostId,
    run_id: RunId,
    selection_generation: u64,
    query: String,
    kinds: Vec<TraceStepKind>,
    statuses: Vec<TraceStepStatus>,
    expected_through_run_seq: Option<u64>,
    cursor: Option<String>,
) -> Result<SomadResponse, TraceError> {
    let (maybe_state, evaluated_epochs) =
        load_authorized_state(node, ctx, profile_id, target_host_id, run_id).await?;
    let ret_gen = node.trace_journal.retention_generation().await;
    let Some(state) = maybe_state else {
        return Err(TraceError::conflict("trace expired"));
    };
    if let Some(exp) = expected_through_run_seq
        && exp != state.through_run_seq
    {
        return Err(TraceError::conflict("through_run_seq watermark mismatch"));
    }

    let delegators_h = hash_strings(&state.provenance.delegators);
    let kinds_json = serde_json::to_string(&kinds).unwrap_or_default();
    let statuses_json = serde_json::to_string(&statuses).unwrap_or_default();
    let ph = params_hash(&[&query, &kinds_json, &statuses_json]);

    let start_idx = if let Some(tok) = cursor.as_deref() {
        let decoded = decode_cursor(
            node.trace_journal.cursor_key(),
            tok,
            &ctx.principal_id,
            &delegators_h,
            profile_id,
            target_host_id,
            run_id,
            "search_run_trace",
            &ph,
            ret_gen,
        )?;
        if decoded.through_run_seq != state.through_run_seq {
            return Err(TraceError::conflict("trace snapshot watermark advanced"));
        }
        decoded.index
    } else {
        0
    };

    let all_hits = state.search(&query, &kinds, &statuses);
    let start_idx = start_idx.min(all_hits.len());
    let mut page_len = MAX_LIST_PAGE_ENTRIES.min(all_hits.len().saturating_sub(start_idx));

    loop {
        let page = all_hits[start_idx..start_idx + page_len].to_vec();
        let next_cursor = (start_idx + page_len < all_hits.len()).then(|| {
            encode_cursor(
                node.trace_journal.cursor_key(),
                &CursorPayload {
                    principal_id: ctx.principal_id.clone(),
                    delegators_hash: delegators_h.clone(),
                    profile_id,
                    target_host_id,
                    run_id,
                    method: "search_run_trace".to_owned(),
                    params_hash: ph.clone(),
                    through_run_seq: state.through_run_seq,
                    retention_generation: ret_gen,
                    direction: "next".to_owned(),
                    index: start_idx + page_len,
                },
            )
        });
        let resp = SomadResponse::RunTraceSearch {
            profile_id,
            target_host_id,
            run_id,
            selection_generation,
            through_run_seq: state.through_run_seq,
            hits: page,
            next_cursor,
            evaluated_epochs: evaluated_epochs.clone(),
        };
        if frame_fits_limit(req_id, &resp) {
            return Ok(resp);
        }
        if page_len <= 1 {
            return Err(TraceError::frame_too_large(
                "single search hit exceeds active frame limit",
            ));
        }
        page_len /= 2;
    }
}

/// Resolves a routing receipt revision to its exact bound execution attempt (`ADR-0014` §4, §6.3).
pub async fn handle_resolve_routing_receipt_trace(
    node: &SomadNode,
    ctx: &ConnectionContext,
    profile_id: Uuid,
    target_host_id: HostId,
    selection_generation: u64,
    receipt_id: Uuid,
    routing_revision: u64,
) -> Result<SomadResponse, TraceError> {
    let policy = node.policy.read().await.clone();
    let local_host_id = HostId::from_uuid(policy.host_id);
    if target_host_id != local_host_id {
        return Err(TraceError::not_found());
    }
    let actor = AuthPrincipal::local_human(policy.host_id, ctx.principal_uuid);
    let is_owner = node
        .owner
        .as_ref()
        .is_some_and(|o| o.owner_id == ctx.principal_uuid);

    let receipt = {
        let store = node.store.read().await;
        let receipt = store
            .state()
            .routing_receipts
            .get(&receipt_id)
            .cloned()
            .ok_or_else(TraceError::not_found)?;
        if receipt.profile_id != profile_id && profile_id != Uuid::nil() {
            return Err(TraceError::not_found());
        }
        if receipt.status == RoutingReceiptStatus::Revoked {
            return Err(TraceError::not_found());
        }
        if !is_owner
            && let Some((slug, _)) = policy
                .bots_by_slug
                .iter()
                .find(|(_, b)| b.id == receipt.lead_bot_id.as_uuid())
            && policy.grant_tier(&actor, slug) < BotCapTier::Observe
        {
            return Err(TraceError::not_found());
        }
        if let Some(proj_id) = receipt.project_id
            && let Some(proj) = store.state().projects.get(&proj_id)
            && !policy.can_view_project(proj.workspace_id, proj.project_id, &actor, &ctx.delegators)
        {
            return Err(TraceError::not_found());
        }
        receipt
    };

    // Check revision conflict AFTER authorization succeeds.
    if receipt.routing_revision != routing_revision
        || receipt.status == RoutingReceiptStatus::Superseded
    {
        return Err(TraceError::conflict(
            "routing receipt revision mismatch or superseded",
        ));
    }

    let epoch = node.epoch_store.lock().await.generation();
    let mut evaluated_epochs = BTreeMap::new();
    evaluated_epochs.insert(local_host_id, epoch);

    // Revalidate receipt status, revision, and binding after awaiting locks so a
    // concurrent reroute during lookup fails closed with RevisionConflict/NotFound.
    let (receipt, bound) = {
        let store = node.store.read().await;
        let fresh = store
            .state()
            .routing_receipts
            .get(&receipt_id)
            .cloned()
            .ok_or_else(TraceError::not_found)?;
        if fresh.status == RoutingReceiptStatus::Revoked {
            return Err(TraceError::not_found());
        }
        let fresh_bound = store
            .state()
            .routing_receipt_runs
            .get(&(receipt_id, routing_revision))
            .copied();
        (fresh, fresh_bound)
    };
    if receipt.routing_revision != routing_revision
        || receipt.status == RoutingReceiptStatus::Superseded
    {
        return Err(TraceError::conflict(
            "routing receipt revision mismatch or superseded",
        ));
    }

    let outcome = match bound {
        Some((internal_thread_id, run_id)) => {
            let (_state, epochs) =
                load_authorized_state(node, ctx, profile_id, target_host_id, run_id).await?;
            evaluated_epochs = epochs;
            RoutingReceiptTraceResolution::Bound {
                run_id,
                internal_thread_id,
            }
        }
        None => RoutingReceiptTraceResolution::NoRun {
            internal_thread_id: receipt.internal_thread_id,
        },
    };

    // Revalidate receipt status, revision, and binding after the last await so a
    // concurrent reroute during lookup never returns a stale Bound or NoRun response.
    {
        let store = node.store.read().await;
        let fresh = store
            .state()
            .routing_receipts
            .get(&receipt_id)
            .ok_or_else(TraceError::not_found)?;
        if fresh.status == RoutingReceiptStatus::Revoked {
            return Err(TraceError::not_found());
        }
        if fresh.routing_revision != routing_revision
            || fresh.status == RoutingReceiptStatus::Superseded
        {
            return Err(TraceError::conflict(
                "routing receipt revision mismatch or superseded",
            ));
        }
        let fresh_bound = store
            .state()
            .routing_receipt_runs
            .get(&(receipt_id, routing_revision))
            .copied();
        if fresh_bound != bound {
            return Err(TraceError::conflict(
                "routing receipt binding changed during lookup",
            ));
        }
    }

    Ok(SomadResponse::RoutingReceiptTrace {
        profile_id,
        target_host_id,
        selection_generation,
        receipt_id,
        routing_revision,
        outcome,
        evaluated_epochs,
    })
}

fn frame_fits_limit(req_id: RequestId, resp: &SomadResponse) -> bool {
    let frame = SomadServerFrame::Response(ResponseEnvelope {
        id: req_id,
        body: resp.clone(),
    });
    serde_json::to_vec(&frame).is_ok_and(|b| b.len() <= MAX_FRAME_BYTES)
}
