//! Glass-Box structured run observability journal, `OTel` fold, search, paging, and retention (`ADR-0014`).

#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::large_enum_variant,
    clippy::if_not_else,
    clippy::match_same_arms,
    clippy::type_complexity,
    clippy::assigning_clones,
    clippy::single_match_else,
    clippy::map_unwrap_or,
    clippy::manual_clamp,
    clippy::redundant_else,
    clippy::format_push_string
)]

pub mod otlp;
pub mod scrubber;
pub mod service;

pub use scrubber::{
    StreamingScrubber, floor_char_boundary, sanitize_controls, scrub_json_value, scrub_text,
};

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use synapse::error::ErrorCode;
use synapse::ids::{BotId, HostId, IssueId, ProjectId, RunId, ThreadId, WorkspaceId};
use synapse::somad::{
    CostStatusWire, OtelSpanEvent, OtelSpanStatusCode, RunStepMutation, RunTraceSpan,
    RunTraceSummary, SpanPayloadDescriptor, TraceContentType, TraceCoverage, TraceMutationOp,
    TracePayloadField, TraceRetentionInfo, TraceRunStatus, TraceSearchField, TraceSearchHit,
    TraceStepKind, TraceStepStatus,
};
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

use crate::fs_util::{hex_decode, hex_encode, sync_dir};

type HmacSha256 = Hmac<Sha256>;

/// Maximum cumulative UTF-8 preview bytes kept per span payload field.
pub const MAX_PREVIEW_BYTES: usize = 4096;
/// Maximum payload bytes returned per `get_run_step_payload` page.
pub const MAX_PAYLOAD_PAGE_BYTES: usize = 65_536;
/// Maximum entries returned per list or search page.
pub const MAX_LIST_PAGE_ENTRIES: usize = 100;
/// Default retention window (7 days).
pub const DEFAULT_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;
/// Default total trace byte budget (512 MiB).
pub const DEFAULT_MAX_TRACE_BYTES: u64 = 512 * 1024 * 1024;
/// Current JSONL WAL schema version.
pub const TRACE_WAL_SCHEMA_VERSION: u32 = 1;

/// Derives a deterministic non-zero 128-bit lowercase hex OTel `trace_id` from `run_id`.
pub fn derive_trace_id(run_id: RunId) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"soma:trace:");
    hasher.update(run_id.as_uuid().as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    if bytes.iter().all(|&b| b == 0) {
        bytes[15] = 1;
    }
    hex_encode(&bytes)
}

/// Derives a deterministic non-zero 64-bit lowercase hex OTel `span_id` from `(run_id, step_id)`.
pub fn derive_span_id(run_id: RunId, step_id: Uuid) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"soma:span:");
    hasher.update(run_id.as_uuid().as_bytes());
    hasher.update(step_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    if bytes.iter().all(|&b| b == 0) {
        bytes[7] = 1;
    }
    hex_encode(&bytes)
}

/// Formats exact millionths of USD (`amount_micros`) as `"<dollars>.<micros:06>"`.
pub fn format_cost_usd_micros(micros: u64) -> String {
    let dollars = micros / 1_000_000;
    let rem = micros % 1_000_000;
    format!("{dollars}.{rem:06}")
}

/// Full authorization provenance recorded with a run trace (`ADR-0014` §6.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_id: Option<IssueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<ThreadId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<BotId>,
    #[serde(default)]
    pub delegators: Vec<String>,
    #[serde(default)]
    pub viewers: Vec<String>,
    #[serde(default)]
    pub source_vaults: BTreeSet<String>,
    #[serde(default)]
    pub peer_tainted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_sequence: Option<u64>,
}

/// Optional per-step usage/cost counters attached to a `step_finish` record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUsageMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_out: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_cached: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd_micros: Option<u64>,
    #[serde(default)]
    pub billable: bool,
}

/// Deduplicated file/line/command deltas attached to a `step_finish` record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepWorkCounters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub edited_paths: Vec<String>,
    #[serde(default)]
    pub lines_added: u64,
    #[serde(default)]
    pub lines_removed: u64,
    #[serde(default)]
    pub command_launched: bool,
    #[serde(default)]
    pub is_parent_rollup: bool,
}

/// Versioned JSONL record persisted to `<state_dir>/runs/<run_id>.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TraceWalRecord {
    RunStart {
        #[serde(rename = "v")]
        schema_version: u32,
        #[serde(rename = "rid")]
        run_id: RunId,
        #[serde(rename = "tid")]
        trace_id: String,
        #[serde(rename = "inc")]
        incarnation_id: String,
        #[serde(rename = "tms")]
        started_at_ms: u64,
        #[serde(rename = "tns")]
        start_time_unix_nano: u64,
        #[serde(rename = "prov")]
        provenance: TraceProvenance,
    },
    RunSource {
        #[serde(rename = "v")]
        schema_version: u32,
        #[serde(rename = "rid")]
        run_id: RunId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegator: Option<String>,
        #[serde(default)]
        peer_tainted: bool,
    },
    Start {
        #[serde(rename = "v")]
        schema_version: u32,
        #[serde(rename = "rid")]
        run_id: RunId,
        #[serde(rename = "sid")]
        step_id: Uuid,
        #[serde(rename = "seq")]
        run_seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_event_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_step_id: Option<Uuid>,
        kind: TraceStepKind,
        name: String,
        #[serde(rename = "tms")]
        started_at_ms: u64,
        #[serde(rename = "oms")]
        offset_ms: u64,
        #[serde(rename = "tns")]
        start_time_unix_nano: u64,
        #[serde(rename = "ict")]
        input_content_type: TraceContentType,
        #[serde(rename = "rct")]
        result_content_type: TraceContentType,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        attributes: BTreeMap<String, serde_json::Value>,
    },
    Chunk {
        #[serde(rename = "v")]
        schema_version: u32,
        #[serde(rename = "rid")]
        run_id: RunId,
        #[serde(rename = "sid")]
        step_id: Uuid,
        #[serde(rename = "seq")]
        run_seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_event_id: Option<String>,
        field: TracePayloadField,
        #[serde(rename = "ct")]
        content_type: TraceContentType,
        #[serde(rename = "off")]
        byte_offset: u64,
        data: String,
    },
    Finish {
        #[serde(rename = "v")]
        schema_version: u32,
        #[serde(rename = "rid")]
        run_id: RunId,
        #[serde(rename = "sid")]
        step_id: Uuid,
        #[serde(rename = "seq")]
        run_seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_event_id: Option<String>,
        status: TraceStepStatus,
        #[serde(rename = "dms", default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
        #[serde(rename = "ens", default, skip_serializing_if = "Option::is_none")]
        end_time_unix_nano: Option<u64>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        attributes: BTreeMap<String, serde_json::Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        events: Vec<OtelSpanEvent>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage: Option<StepUsageMetrics>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        counters: Option<StepWorkCounters>,
        #[serde(rename = "in_gap", default, skip_serializing_if = "std::ops::Not::not")]
        input_dropped: bool,
        #[serde(
            rename = "out_gap",
            default,
            skip_serializing_if = "std::ops::Not::not"
        )]
        result_dropped: bool,
    },
    Coverage {
        #[serde(rename = "v")]
        schema_version: u32,
        #[serde(rename = "rid")]
        run_id: RunId,
        #[serde(rename = "cov")]
        coverage: TraceCoverage,
    },
    RunEnd {
        #[serde(rename = "v")]
        schema_version: u32,
        #[serde(rename = "rid")]
        run_id: RunId,
        status: TraceRunStatus,
        #[serde(rename = "dms", default, skip_serializing_if = "Option::is_none")]
        total_ms: Option<u64>,
        #[serde(rename = "fms")]
        finished_at_ms: u64,
        #[serde(rename = "cov")]
        coverage: TraceCoverage,
        #[serde(rename = "otlp_cov", default, skip_serializing_if = "Option::is_none")]
        otlp_export_coverage: Option<TraceCoverage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authoritative_cost_usd_micros: Option<u64>,
        #[serde(rename = "acr", default)]
        authoritative_cost_reported: bool,
        #[serde(rename = "srev", default, skip_serializing_if = "Option::is_none")]
        summary_revision: Option<u64>,
    },
}

/// Live notification published on a run trace's broadcast channel.
#[derive(Debug, Clone)]
pub enum TraceLiveUpdate {
    Step {
        mutation: RunStepMutation,
        summary: RunTraceSummary,
    },
    Summary {
        through_run_seq: u64,
        summary: RunTraceSummary,
    },
    Expired {
        retention_generation: u64,
    },
    SourceAdded {
        vault_id: Option<String>,
        peer_tainted: bool,
    },
}

/// Internal error type for trace journal operations.
#[derive(Debug, Clone)]
pub struct TraceError {
    pub code: ErrorCode,
    pub message: String,
}

impl TraceError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn not_found() -> Self {
        Self::new(ErrorCode::NotFound, "trace not found")
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::RevisionConflict, msg)
    }

    pub fn frame_too_large(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::FrameTooLarge, msg)
    }
}

/// Parameters binding an opaque HMAC-SHA256 cursor (`ADR-0014` §4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CursorPayload {
    pub principal_id: String,
    pub delegators_hash: String,
    pub profile_id: Uuid,
    pub target_host_id: HostId,
    pub run_id: RunId,
    pub method: String,
    pub params_hash: String,
    pub through_run_seq: u64,
    pub retention_generation: u64,
    pub direction: String,
    pub index: usize,
}

/// Encodes and authenticates a cursor using HMAC-SHA256.
pub fn encode_cursor(key: &[u8], payload: &CursorPayload) -> String {
    let raw = serde_json::to_vec(payload).expect("cursor payload serialization");
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(&raw);
    let sig = mac.finalize().into_bytes();
    format!("{}.{}", hex_encode(&raw), hex_encode(&sig[..16]))
}

/// Decodes and verifies a cursor, checking all scope/watermark/retention bindings.
pub fn decode_cursor(
    key: &[u8],
    token: &str,
    expected_principal_id: &str,
    expected_delegators_hash: &str,
    expected_profile_id: Uuid,
    expected_host_id: HostId,
    expected_run_id: RunId,
    expected_method: &str,
    expected_params_hash: &str,
    expected_retention_generation: u64,
) -> Result<CursorPayload, TraceError> {
    let (raw_hex, sig_hex) = token
        .split_once('.')
        .ok_or_else(|| TraceError::conflict("invalid trace cursor"))?;
    let raw = hex_decode(raw_hex).map_err(|_| TraceError::conflict("invalid trace cursor"))?;
    let sig = hex_decode(sig_hex).map_err(|_| TraceError::conflict("invalid trace cursor"))?;
    if sig.len() != 16 {
        return Err(TraceError::conflict("invalid trace cursor"));
    }
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(&raw);
    if mac.verify_slice(&sig).is_err() {
        // Compute full digest check on first 16 bytes in constant time.
        let mut mac2 = HmacSha256::new_from_slice(key).expect("hmac key");
        mac2.update(&raw);
        let expected = mac2.finalize().into_bytes();
        if !constant_time_eq(&expected[..16], &sig) {
            return Err(TraceError::conflict("invalid trace cursor"));
        }
    }
    let payload: CursorPayload =
        serde_json::from_slice(&raw).map_err(|_| TraceError::conflict("invalid trace cursor"))?;
    if payload.principal_id != expected_principal_id
        || payload.delegators_hash != expected_delegators_hash
        || payload.profile_id != expected_profile_id
        || payload.target_host_id != expected_host_id
        || payload.run_id != expected_run_id
        || payload.method != expected_method
        || payload.params_hash != expected_params_hash
        || payload.retention_generation != expected_retention_generation
    {
        return Err(TraceError::conflict(
            "trace cursor scope or watermark mismatch",
        ));
    }
    Ok(payload)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hash_strings(items: &[String]) -> String {
    let mut sorted = items.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut hasher = Sha256::new();
    for item in sorted {
        hasher.update((item.len() as u64).to_be_bytes());
        hasher.update(item.as_bytes());
    }
    hex_encode(&hasher.finalize()[..16])
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct FoldedStep {
    span: RunTraceSpan,
    input_bytes: String,
    result_bytes: String,
    input_preview_frozen: bool,
    result_preview_frozen: bool,
    input_dropped: bool,
    result_dropped: bool,
    input_scrubber: StreamingScrubber,
    result_scrubber: StreamingScrubber,
    usage: Option<StepUsageMetrics>,
    counters: Option<StepWorkCounters>,
}

/// Complete folded state for one run attempt.
#[derive(Debug, Clone)]
pub struct RunTraceState {
    pub run_id: RunId,
    pub trace_id: String,
    pub started_at_ms: u64,
    pub start_time_unix_nano: u64,
    pub start_instant: Option<Instant>,
    pub finished_at_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub status: TraceRunStatus,
    pub coverage: TraceCoverage,
    pub otlp_export_coverage: Option<TraceCoverage>,
    pub summary_revision: u64,
    pub through_run_seq: u64,
    pub provenance: TraceProvenance,
    pub authoritative_cost_usd_micros: Option<u64>,
    pub authoritative_cost_reported: bool,
    pub expired: bool,
    pub retention_generation: u64,
    pub wal_size_bytes: u64,
    dynamic_secrets: Vec<String>,
    seen_source_event_ids: BTreeSet<String>,
    steps: BTreeMap<Uuid, FoldedStep>,
    step_order: Vec<Uuid>,
    mutations: Vec<RunStepMutation>,
    wal_failed: bool,
}

impl RunTraceState {
    pub fn new(
        run_id: RunId,
        provenance: TraceProvenance,
        started_at_ms: u64,
        start_time_unix_nano: u64,
        start_instant: Option<Instant>,
        dynamic_secrets: Vec<String>,
        retention_generation: u64,
    ) -> Self {
        Self {
            run_id,
            trace_id: derive_trace_id(run_id),
            started_at_ms,
            start_time_unix_nano,
            start_instant,
            finished_at_ms: None,
            total_ms: None,
            status: TraceRunStatus::Running,
            coverage: TraceCoverage::Complete,
            otlp_export_coverage: None,
            summary_revision: 1,
            through_run_seq: 0,
            provenance,
            authoritative_cost_usd_micros: None,
            authoritative_cost_reported: false,
            expired: false,
            retention_generation,
            wal_size_bytes: 0,
            dynamic_secrets,
            seen_source_event_ids: BTreeSet::new(),
            steps: BTreeMap::new(),
            step_order: Vec::new(),
            mutations: Vec::new(),
            wal_failed: false,
        }
    }

    pub fn spans_in_order(&self) -> Vec<RunTraceSpan> {
        self.step_order
            .iter()
            .filter_map(|id| self.steps.get(id).map(|s| s.span.clone()))
            .collect()
    }

    pub fn span_count(&self) -> usize {
        self.step_order.len()
    }

    pub fn get_field_payload(
        &self,
        step_id: Uuid,
        field: TracePayloadField,
    ) -> Option<(TraceContentType, bool, &str)> {
        let step = self.steps.get(&step_id)?;
        match field {
            TracePayloadField::Input => Some((
                step.span.input.content_type,
                step.span.input.complete,
                &step.input_bytes,
            )),
            TracePayloadField::Result => Some((
                step.span.result.content_type,
                step.span.result.complete,
                &step.result_bytes,
            )),
        }
    }

    /// Computes the authoritative `RunTraceSummary` using interval-union math (`OBS-02`).
    pub fn build_summary(&self) -> RunTraceSummary {
        let snapshot_elapsed_ms = match self.total_ms {
            Some(ms) => Some(ms),
            None => self
                .start_instant
                .map(|inst| u64::try_from(inst.elapsed().as_millis()).unwrap_or(u64::MAX)),
        };

        let mut tool_intervals: Vec<(u64, u64)> = Vec::new();
        let mut model_intervals: Vec<(u64, u64)> = Vec::new();
        let mut tools_missing_timing = false;
        let mut model_missing_timing = false;

        let mut slowest: Option<(u64, u64, Uuid)> = None; // (duration_ms, start_run_seq, step_id)

        let mut edited_paths: BTreeSet<String> = BTreeSet::new();
        let mut seen_op_ids: BTreeSet<String> = BTreeSet::new();
        let mut lines_added: u64 = 0;
        let mut lines_removed: u64 = 0;
        let mut commands_count: u64 = 0;
        let mut saw_any_counters = false;

        let mut tokens_in_sum: u64 = 0;
        let mut tokens_out_sum: u64 = 0;
        let mut tokens_cached_sum: u64 = 0;
        let mut saw_tokens_in = false;
        let mut saw_tokens_out = false;
        let mut saw_tokens_cached = false;

        let mut billable_count: u64 = 0;
        let mut billable_reported_count: u64 = 0;
        let mut billable_cost_sum: u64 = 0;

        let clip_end = snapshot_elapsed_ms.unwrap_or(u64::MAX);

        for step_id in &self.step_order {
            let Some(folded) = self.steps.get(step_id) else {
                continue;
            };
            let span = &folded.span;

            let interval = match span.duration_ms {
                Some(dur) => Some((
                    span.offset_ms.min(clip_end),
                    span.offset_ms.saturating_add(dur).min(clip_end),
                )),
                None if span.status == TraceStepStatus::Running => {
                    snapshot_elapsed_ms.map(|now| (span.offset_ms.min(now), now))
                }
                None => None,
            };

            match span.kind {
                TraceStepKind::Tool => match interval {
                    Some((s, e)) if e > s => tool_intervals.push((s, e)),
                    Some(_) => {}
                    None => tools_missing_timing = true,
                },
                TraceStepKind::Model => match interval {
                    Some((s, e)) if e > s => model_intervals.push((s, e)),
                    Some(_) => {}
                    None => model_missing_timing = true,
                },
                _ => {}
            }

            if span.status != TraceStepStatus::Running
                && let Some(dur) = span.duration_ms
            {
                let replace = match slowest {
                    None => true,
                    Some((best_dur, best_seq, _)) => {
                        dur > best_dur || (dur == best_dur && span.start_run_seq < best_seq)
                    }
                };
                if replace {
                    slowest = Some((dur, span.start_run_seq, span.step_id));
                }
            }

            if let Some(counters) = &folded.counters
                && !counters.is_parent_rollup
            {
                let fresh = match &counters.operation_id {
                    Some(op_id) => seen_op_ids.insert(op_id.clone()),
                    None => true,
                };
                if fresh {
                    saw_any_counters = true;
                    for p in &counters.edited_paths {
                        edited_paths.insert(p.clone());
                    }
                    lines_added = lines_added.saturating_add(counters.lines_added);
                    lines_removed = lines_removed.saturating_add(counters.lines_removed);
                    if counters.command_launched {
                        commands_count = commands_count.saturating_add(1);
                    }
                }
            }

            if let Some(usage) = &folded.usage {
                if let Some(v) = usage.tokens_in {
                    saw_tokens_in = true;
                    tokens_in_sum = tokens_in_sum.saturating_add(v);
                }
                if let Some(v) = usage.tokens_out {
                    saw_tokens_out = true;
                    tokens_out_sum = tokens_out_sum.saturating_add(v);
                }
                if let Some(v) = usage.tokens_cached {
                    saw_tokens_cached = true;
                    tokens_cached_sum = tokens_cached_sum.saturating_add(v);
                }
                if usage.billable {
                    billable_count = billable_count.saturating_add(1);
                    if let Some(c) = usage.cost_usd_micros {
                        billable_reported_count = billable_reported_count.saturating_add(1);
                        billable_cost_sum = billable_cost_sum.saturating_add(c);
                    }
                }
            }
        }

        let tools_union = union_intervals(tool_intervals);
        let model_union = union_intervals(model_intervals);
        let model_excl = subtract_intervals(&model_union, &tools_union);

        let tools_ms = if tools_missing_timing {
            None
        } else {
            Some(measure_intervals(&tools_union))
        };
        let model_ms = if model_missing_timing || tools_missing_timing {
            None
        } else {
            Some(measure_intervals(&model_excl))
        };

        let tokens_in = saw_tokens_in.then_some(tokens_in_sum);
        let tokens_out = saw_tokens_out.then_some(tokens_out_sum);
        let tokens_cached = saw_tokens_cached.then_some(tokens_cached_sum);
        let total_tokens = match (tokens_in, tokens_out) {
            (Some(i), Some(o)) => Some(i.saturating_add(o)),
            _ => None,
        };
        let cached_percent = match (tokens_in, tokens_cached) {
            (Some(i), Some(c)) if i > 0 && c <= i => {
                let num = u128::from(c) * 100 + u128::from(i) / 2;
                let pct = num / u128::from(i);
                u8::try_from(pct).ok()
            }
            _ => None,
        };

        let (cost_status, cost_usd) = if self.authoritative_cost_reported {
            match self.authoritative_cost_usd_micros {
                Some(m) => (CostStatusWire::Reported, Some(format_cost_usd_micros(m))),
                None => (CostStatusWire::Unreported, None),
            }
        } else if billable_count > 0 && billable_reported_count == billable_count {
            (
                CostStatusWire::Reported,
                Some(format_cost_usd_micros(billable_cost_sum)),
            )
        } else {
            (CostStatusWire::Unreported, None)
        };

        RunTraceSummary {
            summary_revision: self.summary_revision,
            coverage: self.coverage,
            otlp_export_coverage: self.otlp_export_coverage,
            status: self.status,
            total_ms: snapshot_elapsed_ms,
            model_ms,
            tools_ms,
            slowest_step_id: slowest.map(|(_, _, id)| id),
            step_count: self.step_order.len() as u64,
            files_changed: saw_any_counters.then_some(edited_paths.len() as u64),
            lines_added: saw_any_counters.then_some(lines_added),
            lines_removed: saw_any_counters.then_some(lines_removed),
            commands_count: saw_any_counters.then_some(commands_count),
            tokens_in,
            tokens_out,
            tokens_cached,
            total_tokens,
            cached_percent,
            cost_status,
            cost_usd,
        }
    }

    /// Searches across step names, commands, inputs, results, and published reasoning,
    /// returning exact original sanitized UTF-8 byte offsets even under Unicode lowercase expansion.
    pub fn search(
        &self,
        query: &str,
        kinds: &[TraceStepKind],
        statuses: &[TraceStepStatus],
    ) -> Vec<TraceSearchHit> {
        let needle = query.to_lowercase();
        let mut hits = Vec::new();
        for step_id in &self.step_order {
            let Some(folded) = self.steps.get(step_id) else {
                continue;
            };
            let span = &folded.span;
            if !kinds.is_empty() && !kinds.contains(&span.kind) {
                continue;
            }
            if !statuses.is_empty() && !statuses.contains(&span.status) {
                continue;
            }
            if needle.is_empty() {
                hits.push(TraceSearchHit {
                    step_id: span.step_id,
                    start_run_seq: span.start_run_seq,
                    kind: span.kind,
                    status: span.status,
                    field: TraceSearchField::Name,
                    byte_offset: 0,
                    match_byte_len: 0,
                    snippet: bounded_snippet(&span.name, 0, 0),
                    through_run_seq: self.through_run_seq,
                });
                continue;
            }

            let mut candidates: Vec<(TraceSearchField, &str)> =
                vec![(TraceSearchField::Name, &span.name)];
            if let Some(cmd) = span.attributes.get("soma.command").and_then(|v| v.as_str()) {
                candidates.push((TraceSearchField::Command, cmd));
            }
            if span.kind == TraceStepKind::Reasoning {
                candidates.push((TraceSearchField::Reasoning, &folded.result_bytes));
            }
            if !folded.input_bytes.is_empty() {
                candidates.push((TraceSearchField::Input, &folded.input_bytes));
            }
            if !folded.result_bytes.is_empty() {
                candidates.push((TraceSearchField::Result, &folded.result_bytes));
            }

            for (field, text) in candidates {
                for (byte_offset, match_byte_len) in find_case_insensitive_utf8(text, &needle) {
                    hits.push(TraceSearchHit {
                        step_id: span.step_id,
                        start_run_seq: span.start_run_seq,
                        kind: span.kind,
                        status: span.status,
                        field,
                        byte_offset: byte_offset as u64,
                        match_byte_len: match_byte_len as u64,
                        snippet: bounded_snippet(text, byte_offset, match_byte_len),
                        through_run_seq: self.through_run_seq,
                    });
                }
            }
        }
        hits
    }

    pub fn mutations_after(&self, after_run_seq: u64) -> Vec<RunStepMutation> {
        self.mutations
            .iter()
            .filter(|m| m.run_seq > after_run_seq)
            .cloned()
            .collect()
    }

    fn apply_record(&mut self, record: &TraceWalRecord) -> Option<RunStepMutation> {
        match record {
            TraceWalRecord::RunStart {
                trace_id,
                started_at_ms,
                start_time_unix_nano,
                provenance,
                ..
            } => {
                self.trace_id = trace_id.clone();
                self.started_at_ms = *started_at_ms;
                self.start_time_unix_nano = *start_time_unix_nano;
                self.provenance = provenance.clone();
                None
            }
            TraceWalRecord::RunSource {
                vault_id,
                delegator,
                peer_tainted,
                ..
            } => {
                if let Some(v) = vault_id {
                    self.provenance.source_vaults.insert(v.clone());
                }
                if let Some(d) = delegator
                    && !self.provenance.delegators.contains(d)
                {
                    self.provenance.delegators.push(d.clone());
                }
                if *peer_tainted {
                    self.provenance.peer_tainted = true;
                }
                None
            }
            TraceWalRecord::Start {
                run_id,
                step_id,
                run_seq,
                source_event_id,
                parent_step_id,
                kind,
                name,
                started_at_ms,
                offset_ms,
                start_time_unix_nano,
                input_content_type,
                result_content_type,
                attributes,
                ..
            } => {
                if self.steps.contains_key(step_id) {
                    return None;
                }
                if let Some(pid) = parent_step_id
                    && !self.steps.contains_key(pid)
                {
                    self.coverage = TraceCoverage::Partial;
                    return None;
                }
                if let Some(sid) = source_event_id {
                    self.seen_source_event_ids.insert(sid.clone());
                }
                let parent_span_id = parent_step_id.map(|pid| derive_span_id(*run_id, pid));
                let span = RunTraceSpan {
                    step_id: *step_id,
                    parent_step_id: *parent_step_id,
                    trace_id: self.trace_id.clone(),
                    span_id: derive_span_id(*run_id, *step_id),
                    parent_span_id,
                    start_run_seq: *run_seq,
                    latest_run_seq: *run_seq,
                    kind: *kind,
                    name: name.clone(),
                    started_at_ms: *started_at_ms,
                    offset_ms: *offset_ms,
                    duration_ms: None,
                    start_time_unix_nano: *start_time_unix_nano,
                    end_time_unix_nano: None,
                    status: TraceStepStatus::Running,
                    otel_status: OtelSpanStatusCode::Unset,
                    attributes: attributes.clone(),
                    events: Vec::new(),
                    input: SpanPayloadDescriptor {
                        content_type: *input_content_type,
                        byte_length: 0,
                        preview: String::new(),
                        truncated: false,
                        complete: false,
                    },
                    result: SpanPayloadDescriptor {
                        content_type: *result_content_type,
                        byte_length: 0,
                        preview: String::new(),
                        truncated: false,
                        complete: false,
                    },
                };
                self.through_run_seq = (*run_seq).max(self.through_run_seq);
                self.summary_revision = self.summary_revision.saturating_add(1);
                if !self.steps.contains_key(step_id) {
                    self.step_order.push(*step_id);
                }
                self.steps.insert(
                    *step_id,
                    FoldedStep {
                        span: span.clone(),
                        input_bytes: String::new(),
                        result_bytes: String::new(),
                        input_preview_frozen: false,
                        result_preview_frozen: false,
                        input_dropped: false,
                        result_dropped: false,
                        input_scrubber: StreamingScrubber::new(self.dynamic_secrets.clone()),
                        result_scrubber: StreamingScrubber::new(self.dynamic_secrets.clone()),
                        usage: None,
                        counters: None,
                    },
                );
                let mutation = RunStepMutation {
                    run_seq: *run_seq,
                    step_id: *step_id,
                    op: TraceMutationOp::Start,
                    span: Some(span),
                    chunk_field: None,
                    byte_offset: None,
                    preview_append: None,
                    descriptor: None,
                };
                self.mutations.push(mutation.clone());
                Some(mutation)
            }
            TraceWalRecord::Chunk {
                step_id,
                run_seq,
                source_event_id,
                field,
                content_type,
                byte_offset,
                data,
                ..
            } => {
                if let Some(sid) = source_event_id {
                    self.seen_source_event_ids.insert(sid.clone());
                }
                let folded = self.steps.get_mut(step_id)?;
                if folded.span.status != TraceStepStatus::Running {
                    self.coverage = TraceCoverage::Partial;
                    self.summary_revision = self.summary_revision.saturating_add(1);
                    return None;
                }
                let (buf, desc, preview_frozen) = match field {
                    TracePayloadField::Input => (
                        &mut folded.input_bytes,
                        &mut folded.span.input,
                        &mut folded.input_preview_frozen,
                    ),
                    TracePayloadField::Result => (
                        &mut folded.result_bytes,
                        &mut folded.span.result,
                        &mut folded.result_preview_frozen,
                    ),
                };
                if *byte_offset as usize != buf.len() {
                    self.coverage = TraceCoverage::Partial;
                    return None;
                }
                // Preserve the initial document content_type across split chunks; only downgrade
                // if chunks disagree. Final JSON validity is checked on Finish once assembled.
                if buf.is_empty() {
                    desc.content_type = *content_type;
                } else if *content_type != desc.content_type {
                    desc.content_type = TraceContentType::TextPlain;
                }
                let prev_preview_len = desc.preview.len();
                buf.push_str(data);
                desc.byte_length = buf.len() as u64;
                // Keep preview strictly as a prefix of the sanitized payload: once a scalar
                // cannot fit in MAX_PREVIEW_BYTES, freeze preview so later chunks cannot skip bytes.
                let preview_append = if !*preview_frozen && prev_preview_len < MAX_PREVIEW_BYTES {
                    let remaining = MAX_PREVIEW_BYTES - prev_preview_len;
                    let take = floor_char_boundary(data, remaining);
                    if take < data.len() {
                        *preview_frozen = true;
                    }
                    let slice = &data[..take];
                    desc.preview.push_str(slice);
                    (!slice.is_empty()).then(|| slice.to_owned())
                } else {
                    *preview_frozen = true;
                    None
                };
                desc.truncated = buf.len() > desc.preview.len();
                folded.span.latest_run_seq = *run_seq;
                self.through_run_seq = (*run_seq).max(self.through_run_seq);
                let mutation = RunStepMutation {
                    run_seq: *run_seq,
                    step_id: *step_id,
                    op: TraceMutationOp::Chunk,
                    span: None,
                    chunk_field: Some(*field),
                    byte_offset: Some(*byte_offset),
                    preview_append,
                    descriptor: Some(desc.clone()),
                };
                self.mutations.push(mutation.clone());
                Some(mutation)
            }
            TraceWalRecord::Finish {
                step_id,
                run_seq,
                source_event_id,
                status,
                duration_ms,
                end_time_unix_nano,
                attributes,
                events,
                usage,
                counters,
                input_dropped,
                result_dropped,
                ..
            } => {
                if let Some(sid) = source_event_id {
                    self.seen_source_event_ids.insert(sid.clone());
                }
                let folded = self.steps.get_mut(step_id)?;
                folded.input_dropped |= *input_dropped;
                folded.result_dropped |= *result_dropped;
                folded.span.status = *status;
                folded.span.otel_status = match status {
                    TraceStepStatus::Succeeded => OtelSpanStatusCode::Ok,
                    TraceStepStatus::Failed | TraceStepStatus::Interrupted => {
                        OtelSpanStatusCode::Error
                    }
                    TraceStepStatus::Running | TraceStepStatus::Cancelled => {
                        OtelSpanStatusCode::Unset
                    }
                };
                folded.span.duration_ms = *duration_ms;
                folded.span.end_time_unix_nano = *end_time_unix_nano;
                for (k, v) in attributes {
                    folded.span.attributes.insert(k.clone(), v.clone());
                }
                folded.span.events.extend(events.clone());
                folded.span.input.complete = !folded.input_dropped;
                folded.span.result.complete = !folded.result_dropped;
                if folded.span.input.content_type == TraceContentType::ApplicationJson
                    && !folded.input_bytes.is_empty()
                    && serde_json::from_str::<serde_json::Value>(&folded.input_bytes).is_err()
                {
                    folded.span.input.content_type = TraceContentType::TextPlain;
                }
                if folded.span.result.content_type == TraceContentType::ApplicationJson
                    && !folded.result_bytes.is_empty()
                    && serde_json::from_str::<serde_json::Value>(&folded.result_bytes).is_err()
                {
                    folded.span.result.content_type = TraceContentType::TextPlain;
                }
                folded.span.latest_run_seq = *run_seq;
                folded.usage = match (folded.usage.take(), usage.clone()) {
                    (Some(mut prev), Some(next)) => {
                        if next.tokens_in.is_some() {
                            prev.tokens_in = next.tokens_in;
                        }
                        if next.tokens_out.is_some() {
                            prev.tokens_out = next.tokens_out;
                        }
                        if next.tokens_cached.is_some() {
                            prev.tokens_cached = next.tokens_cached;
                        }
                        if next.cost_usd_micros.is_some() {
                            prev.cost_usd_micros = next.cost_usd_micros;
                        }
                        prev.billable |= next.billable;
                        Some(prev)
                    }
                    (prev, next) => next.or(prev),
                };
                folded.counters = counters.clone();
                self.through_run_seq = (*run_seq).max(self.through_run_seq);
                self.summary_revision = self.summary_revision.saturating_add(1);
                let mutation = RunStepMutation {
                    run_seq: *run_seq,
                    step_id: *step_id,
                    op: TraceMutationOp::Finish,
                    span: Some(folded.span.clone()),
                    chunk_field: None,
                    byte_offset: None,
                    preview_append: None,
                    descriptor: None,
                };
                self.mutations.push(mutation.clone());
                Some(mutation)
            }
            TraceWalRecord::Coverage { coverage, .. } => {
                self.coverage = worse_coverage(self.coverage, *coverage);
                self.summary_revision = self.summary_revision.saturating_add(1);
                None
            }
            TraceWalRecord::RunEnd {
                status,
                total_ms,
                finished_at_ms,
                coverage,
                otlp_export_coverage,
                authoritative_cost_usd_micros,
                authoritative_cost_reported,
                summary_revision,
                ..
            } => {
                self.status = *status;
                self.total_ms = *total_ms;
                self.finished_at_ms = Some(*finished_at_ms);
                self.coverage = worse_coverage(self.coverage, *coverage);
                self.otlp_export_coverage = *otlp_export_coverage;
                self.authoritative_cost_usd_micros = *authoritative_cost_usd_micros;
                self.authoritative_cost_reported = *authoritative_cost_reported;
                let bumped = self.summary_revision.saturating_add(1);
                self.summary_revision = summary_revision.map_or(bumped, |r| r.max(bumped));
                None
            }
        }
    }
}

fn worse_coverage(a: TraceCoverage, b: TraceCoverage) -> TraceCoverage {
    match (a, b) {
        (TraceCoverage::Unavailable, _) | (_, TraceCoverage::Unavailable) => {
            TraceCoverage::Unavailable
        }
        (TraceCoverage::Partial, _) | (_, TraceCoverage::Partial) => TraceCoverage::Partial,
        _ => TraceCoverage::Complete,
    }
}

fn union_intervals(mut intervals: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    intervals.retain(|(s, e)| e > s);
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_unstable();
    let mut merged = vec![intervals[0]];
    for (s, e) in intervals.into_iter().skip(1) {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    merged
}

fn subtract_intervals(base: &[(u64, u64)], sub: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut result = Vec::new();
    for &(mut bs, be) in base {
        for &(ss, se) in sub {
            if se <= bs {
                continue;
            }
            if ss >= be {
                break;
            }
            if ss > bs {
                result.push((bs, ss));
            }
            bs = bs.max(se);
            if bs >= be {
                break;
            }
        }
        if bs < be {
            result.push((bs, be));
        }
    }
    result
}

fn measure_intervals(intervals: &[(u64, u64)]) -> u64 {
    intervals
        .iter()
        .fold(0u64, |acc, (s, e)| acc.saturating_add(e.saturating_sub(*s)))
}

/// Finds all literal case-insensitive matches of `lowercase_needle` in `haystack`,
/// returning `(byte_offset, match_byte_len)` in the **original** UTF-8 bytes of `haystack`.
/// Handles characters whose Unicode lowercase changes byte width (e.g. `İ` -> `i\u{307}`).
pub fn find_case_insensitive_utf8(haystack: &str, lowercase_needle: &str) -> Vec<(usize, usize)> {
    if lowercase_needle.is_empty() || haystack.is_empty() {
        return Vec::new();
    }
    let mut folded = String::with_capacity(haystack.len());
    // Map each byte in `folded` back to the original (start, end) byte range in `haystack`.
    let mut byte_map: Vec<(usize, usize)> = Vec::with_capacity(haystack.len());
    for (orig_start, ch) in haystack.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        for lower in ch.to_lowercase() {
            let mut buf = [0u8; 4];
            let enc = lower.encode_utf8(&mut buf);
            folded.push_str(enc);
            for _ in 0..enc.len() {
                byte_map.push((orig_start, orig_end));
            }
        }
    }
    let mut matches = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = folded[search_from..].find(lowercase_needle) {
        let f_start = search_from + rel;
        let f_end = f_start + lowercase_needle.len();
        if let (Some(&(orig_start, _)), Some(&(_, orig_end))) =
            (byte_map.get(f_start), byte_map.get(f_end.saturating_sub(1)))
        {
            matches.push((orig_start, orig_end.saturating_sub(orig_start)));
        }
        search_from = f_end;
    }
    matches
}

fn bounded_snippet(text: &str, byte_offset: usize, match_byte_len: usize) -> String {
    const CTX: usize = 64;
    let raw_start = byte_offset.saturating_sub(CTX);
    let raw_end = byte_offset
        .saturating_add(match_byte_len)
        .saturating_add(CTX)
        .min(text.len());
    let start = floor_char_boundary(text, raw_start);
    let end = floor_char_boundary(text, raw_end);
    text[start..end].to_owned()
}

/// Slices `text` for `get_run_step_payload` at UTF-8 scalar boundaries up to `max_bytes`.
/// Returns `(byte_offset, slice, next_offset)`.
pub fn slice_payload_page(
    text: &str,
    requested_start: usize,
    max_bytes: usize,
) -> (usize, String, Option<usize>) {
    if text.is_empty() {
        return (0, String::new(), None);
    }
    let start = floor_char_boundary(text, requested_start.min(text.len()));
    let remaining = &text[start..];
    if remaining.is_empty() {
        return (start, String::new(), None);
    }
    let cap = max_bytes.min(MAX_PAYLOAD_PAGE_BYTES).max(1);
    let mut take = floor_char_boundary(remaining, cap);
    if take == 0 {
        // Ensure at least one scalar if caller gave cap >= scalar len; else signal caller to fail FrameTooLarge.
        let first_len = remaining.chars().next().map(char::len_utf8).unwrap_or(0);
        if first_len > max_bytes {
            return (start, String::new(), None);
        }
        take = first_len;
    }
    let slice = remaining[..take].to_owned();
    let end = start + take;
    let next = (end < text.len()).then_some(end);
    (start, slice, next)
}

#[derive(Debug, Clone)]
struct ExpiredTombstone {
    provenance: TraceProvenance,
    trace_id: String,
    retention_generation: u64,
}

/// Manages Glass-Box JSONL trace WALs, in-memory folded states, retention, and live streams.
pub struct TraceJournalManager {
    runs_dir: PathBuf,
    incarnation_id: String,
    cursor_key: [u8; 32],
    retention_secs: u64,
    max_bytes: u64,
    retention_generation: RwLock<u64>,
    runs: RwLock<BTreeMap<RunId, RunTraceState>>,
    tombstones: RwLock<BTreeMap<RunId, ExpiredTombstone>>,
    channels: RwLock<BTreeMap<RunId, broadcast::Sender<TraceLiveUpdate>>>,
}

impl TraceJournalManager {
    /// Creates a new manager rooted at `<state_dir>/runs` and recovers existing WAL files.
    pub fn open(
        state_dir: &Path,
        retention_secs: u64,
        max_bytes: u64,
        cursor_key: [u8; 32],
    ) -> io::Result<Arc<Self>> {
        let runs_dir = state_dir.join("runs");
        ensure_private_runs_dir(&runs_dir)?;
        let manager = Arc::new(Self {
            runs_dir,
            incarnation_id: Uuid::new_v4().to_string(),
            cursor_key,
            retention_secs,
            max_bytes,
            retention_generation: RwLock::new(1),
            runs: RwLock::new(BTreeMap::new()),
            tombstones: RwLock::new(BTreeMap::new()),
            channels: RwLock::new(BTreeMap::new()),
        });
        manager.recover_existing_sync()?;
        Ok(manager)
    }

    pub fn runs_dir(&self) -> &Path {
        &self.runs_dir
    }

    pub fn cursor_key(&self) -> &[u8; 32] {
        &self.cursor_key
    }

    pub fn retention_secs(&self) -> u64 {
        self.retention_secs
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub async fn retention_generation(&self) -> u64 {
        *self.retention_generation.read().await
    }

    pub async fn retention_info(&self, expired: bool) -> TraceRetentionInfo {
        TraceRetentionInfo {
            retention_secs: self.retention_secs,
            max_bytes: self.max_bytes,
            retention_generation: *self.retention_generation.read().await,
            expired,
        }
    }

    fn wal_path(&self, run_id: RunId) -> PathBuf {
        self.runs_dir.join(format!("{}.jsonl", run_id.as_uuid()))
    }

    fn corrupt_wal_path(&self, run_id: RunId) -> PathBuf {
        self.runs_dir
            .join(format!("{}.corrupt.jsonl", run_id.as_uuid()))
    }

    fn recover_existing_sync(&self) -> io::Result<()> {
        let entries = match fs::read_dir(&self.runs_dir) {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        let mut recovered = BTreeMap::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".jsonl") else {
                continue;
            };
            if stem.contains(".corrupt") {
                continue;
            }
            let Ok(uuid) = Uuid::parse_str(stem) else {
                continue;
            };
            let run_id = RunId::from_uuid(uuid);
            if let Ok(state) =
                recover_single_wal(&self.runs_dir, &path, run_id, &self.incarnation_id)
            {
                recovered.insert(run_id, state);
            }
        }
        if let Ok(mut guard) = self.runs.try_write() {
            *guard = recovered;
            // Enforce retention_secs and max_bytes on startup before returning from open().
            let now_ms = now_unix_ms();
            let cutoff_ms = now_ms.saturating_sub(self.retention_secs.saturating_mul(1000));
            let expired: Vec<RunId> = guard
                .values()
                .filter(|s| {
                    s.status != TraceRunStatus::Running
                        && s.finished_at_ms.is_some_and(|f| f < cutoff_ms)
                })
                .map(|s| s.run_id)
                .collect();
            for id in expired {
                self.evict_run_sync(&mut guard, id);
            }
            let _ = self.prune_orphan_quarantines(&guard, 0);
            loop {
                let total: u64 = guard.values().map(|s| s.wal_size_bytes).sum();
                if total <= self.max_bytes {
                    break;
                }
                let oldest = guard
                    .values()
                    .filter(|s| s.status != TraceRunStatus::Running)
                    .min_by_key(|s| (s.finished_at_ms.unwrap_or(s.started_at_ms), s.run_id))
                    .map(|s| s.run_id);
                let Some(victim) = oldest else {
                    break;
                };
                self.evict_run_sync(&mut guard, victim);
            }
        }
        Ok(())
    }

    fn prune_orphan_quarantines(
        &self,
        runs: &BTreeMap<RunId, RunTraceState>,
        needed: u64,
    ) -> usize {
        let Ok(entries) = fs::read_dir(&self.runs_dir) else {
            return 0;
        };
        let now = SystemTime::now();
        let cutoff = Duration::from_secs(self.retention_secs);
        let mut orphans: Vec<(SystemTime, PathBuf, u64)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(run_id) = parse_quarantine_run_id(name) else {
                continue;
            };
            if runs.contains_key(&run_id) {
                // Sidecar is already accounted for in its active/completed run's wal_size_bytes.
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                orphans.push((mtime, path, meta.len()));
            }
        }
        let mut removed = 0usize;
        let mut kept = Vec::new();
        for (mtime, path, len) in orphans {
            let expired = now
                .duration_since(mtime)
                .map(|age| age > cutoff)
                .unwrap_or(false);
            if expired {
                if fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            } else {
                kept.push((mtime, path, len));
            }
        }
        kept.sort_by_key(|(mtime, path, _)| (*mtime, path.clone()));
        let active_bytes: u64 = runs.values().map(|s| s.wal_size_bytes).sum();
        let mut orphan_bytes: u64 = kept.iter().map(|(_, _, len)| *len).sum();
        for (_, path, len) in kept {
            if active_bytes
                .saturating_add(orphan_bytes)
                .saturating_add(needed)
                <= self.max_bytes
            {
                break;
            }
            if fs::remove_file(&path).is_ok() {
                orphan_bytes = orphan_bytes.saturating_sub(len);
                removed += 1;
            }
        }
        removed
    }

    fn evict_run_sync(&self, runs: &mut BTreeMap<RunId, RunTraceState>, run_id: RunId) {
        let Some(removed) = runs.remove(&run_id) else {
            return;
        };
        let new_gen = if let Ok(mut rgen) = self.retention_generation.try_write() {
            *rgen = rgen.saturating_add(1);
            *rgen
        } else {
            0
        };
        let _ = fs::remove_file(self.wal_path(run_id));
        let _ = fs::remove_file(self.corrupt_wal_path(run_id));
        if let Ok(mut tombstones) = self.tombstones.try_write() {
            tombstones.insert(
                run_id,
                ExpiredTombstone {
                    provenance: removed.provenance,
                    trace_id: removed.trace_id,
                    retention_generation: new_gen,
                },
            );
        }
    }

    fn append_wal_line(&self, run_id: RunId, record: &TraceWalRecord) -> io::Result<u64> {
        let path = self.wal_path(run_id);
        let mut line = serde_json::to_vec(record)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        line.push(b'\n');
        let mut file = open_private_wal_append(&path)?;
        file.write_all(&line)?;
        file.sync_all()?;
        sync_dir(&self.runs_dir)?;
        Ok(line.len() as u64)
    }

    /// Starts a new run trace journal (`run_start` metadata record).
    pub async fn start_run(
        &self,
        run_id: RunId,
        provenance: TraceProvenance,
        dynamic_secrets: Vec<String>,
    ) -> RunTraceSummary {
        let now_ms = now_unix_ms();
        let now_ns = now_unix_nano();
        let ret_gen = *self.retention_generation.read().await;
        let mut state = RunTraceState::new(
            run_id,
            provenance.clone(),
            now_ms,
            now_ns,
            Some(Instant::now()),
            dynamic_secrets,
            ret_gen,
        );
        let record = TraceWalRecord::RunStart {
            schema_version: TRACE_WAL_SCHEMA_VERSION,
            run_id,
            trace_id: state.trace_id.clone(),
            incarnation_id: self.incarnation_id.clone(),
            started_at_ms: now_ms,
            start_time_unix_nano: now_ns,
            provenance,
        };
        let encoded_len = serde_json::to_vec(&record)
            .map(|b| (b.len() + 1) as u64)
            .unwrap_or(0);
        let mut runs = self.runs.write().await;
        // Account for this new run's run_end + coverage reserves plus existing live reserves.
        let headroom = live_terminal_headroom(&runs)
            .saturating_add(RUN_END_RESERVE_BYTES)
            .saturating_add(COVERAGE_RESERVE_BYTES);
        if !self
            .reserve_wal_space(&mut runs, encoded_len.saturating_add(headroom))
            .await
        {
            // Refuse to register a run whose run_start header cannot be durably committed.
            state.wal_failed = true;
            state.coverage = TraceCoverage::Partial;
            return state.build_summary();
        }
        match self.append_wal_line(run_id, &record) {
            Ok(n) => state.wal_size_bytes = state.wal_size_bytes.saturating_add(n),
            Err(_) => {
                state.wal_failed = true;
                state.coverage = TraceCoverage::Partial;
                return state.build_summary();
            }
        }
        let summary = state.build_summary();
        runs.insert(run_id, state);
        drop(runs);
        let (tx, _) = broadcast::channel(512);
        self.channels.write().await.insert(run_id, tx);
        summary
    }

    /// Records a newly introduced dynamic source (Vault, delegator, or peer taint) on a run.
    pub async fn record_source(
        &self,
        run_id: RunId,
        vault_id: Option<String>,
        delegator: Option<String>,
        peer_tainted: bool,
    ) {
        let record = TraceWalRecord::RunSource {
            schema_version: TRACE_WAL_SCHEMA_VERSION,
            run_id,
            vault_id: vault_id.clone(),
            delegator: delegator.clone(),
            peer_tainted,
        };
        let encoded_len = serde_json::to_vec(&record)
            .map(|b| (b.len() + 1) as u64)
            .unwrap_or(0);
        let mut runs = self.runs.write().await;
        match runs.get(&run_id) {
            Some(state) if state.status == TraceRunStatus::Running => {}
            _ => return,
        }
        let headroom = live_terminal_headroom(&runs);
        if !self
            .reserve_wal_space(&mut runs, encoded_len.saturating_add(headroom))
            .await
        {
            let needs_transition = runs
                .get(&run_id)
                .is_some_and(|s| s.coverage != TraceCoverage::Partial);
            if needs_transition {
                let cov_rec = TraceWalRecord::Coverage {
                    schema_version: TRACE_WAL_SCHEMA_VERSION,
                    run_id,
                    coverage: TraceCoverage::Partial,
                };
                let cov_len = serde_json::to_vec(&cov_rec)
                    .map(|b| (b.len() + 1) as u64)
                    .unwrap_or(0);
                let cov_headroom =
                    live_terminal_headroom(&runs).saturating_sub(COVERAGE_RESERVE_BYTES);
                let persisted_cov = if self
                    .reserve_wal_space(&mut runs, cov_len.saturating_add(cov_headroom))
                    .await
                    && let Some(state) = runs.get_mut(&run_id)
                    && let Ok(n) = self.append_wal_line(run_id, &cov_rec)
                {
                    state.wal_size_bytes = state.wal_size_bytes.saturating_add(n);
                    true
                } else {
                    false
                };
                let update = runs.get_mut(&run_id).map(|state| {
                    state.coverage = TraceCoverage::Partial;
                    if persisted_cov {
                        state.summary_revision = state.summary_revision.saturating_add(1);
                    }
                    (state.through_run_seq, state.build_summary())
                });
                drop(runs);
                if let Some((through_run_seq, summary)) = update
                    && let Some(tx) = self.channels.read().await.get(&run_id)
                {
                    let _ = tx.send(TraceLiveUpdate::Summary {
                        through_run_seq,
                        summary,
                    });
                }
            }
            return;
        }
        let Some(state) = runs.get_mut(&run_id) else {
            return;
        };
        match self.append_wal_line(run_id, &record) {
            Ok(n) => state.wal_size_bytes = state.wal_size_bytes.saturating_add(n),
            Err(_) => {
                state.wal_failed = true;
                state.coverage = TraceCoverage::Partial;
                state.summary_revision = state.summary_revision.saturating_add(1);
                return;
            }
        }
        state.apply_record(&record);
        drop(runs);
        if let Some(tx) = self.channels.read().await.get(&run_id) {
            let _ = tx.send(TraceLiveUpdate::SourceAdded {
                vault_id,
                peer_tainted,
            });
        }
    }

    /// Starts a step span, scrubbing name and attributes before persistence.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_step_start(
        &self,
        run_id: RunId,
        step_id: Uuid,
        source_event_id: Option<String>,
        parent_step_id: Option<Uuid>,
        kind: TraceStepKind,
        name: &str,
        input_content_type: TraceContentType,
        result_content_type: TraceContentType,
        attributes: BTreeMap<String, serde_json::Value>,
    ) -> Option<RunStepMutation> {
        let mut runs = self.runs.write().await;
        let state = runs.get_mut(&run_id)?;
        if state.status != TraceRunStatus::Running {
            return None;
        }
        if let Some(sid) = &source_event_id
            && state.seen_source_event_ids.contains(sid)
        {
            return None;
        }
        if state.steps.contains_key(&step_id) {
            return None;
        }
        if let Some(pid) = parent_step_id
            && !state.steps.contains_key(&pid)
        {
            let needs_transition = state.coverage != TraceCoverage::Partial;
            if needs_transition {
                let cov_rec = TraceWalRecord::Coverage {
                    schema_version: TRACE_WAL_SCHEMA_VERSION,
                    run_id,
                    coverage: TraceCoverage::Partial,
                };
                let cov_len = serde_json::to_vec(&cov_rec)
                    .map(|b| (b.len() + 1) as u64)
                    .unwrap_or(0);
                let cov_headroom =
                    live_terminal_headroom(&runs).saturating_sub(COVERAGE_RESERVE_BYTES);
                let persisted_cov = if self
                    .reserve_wal_space(&mut runs, cov_len.saturating_add(cov_headroom))
                    .await
                    && let Some(state) = runs.get_mut(&run_id)
                    && let Ok(n) = self.append_wal_line(run_id, &cov_rec)
                {
                    state.wal_size_bytes = state.wal_size_bytes.saturating_add(n);
                    true
                } else {
                    false
                };
                let summary_update = runs.get_mut(&run_id).map(|state| {
                    state.coverage = TraceCoverage::Partial;
                    if persisted_cov {
                        state.summary_revision = state.summary_revision.saturating_add(1);
                    }
                    (state.through_run_seq, state.build_summary())
                });
                drop(runs);
                if let Some((through_run_seq, summary)) = summary_update
                    && let Some(tx) = self.channels.read().await.get(&run_id)
                {
                    let _ = tx.send(TraceLiveUpdate::Summary {
                        through_run_seq,
                        summary,
                    });
                }
            }
            return None;
        }
        let run_seq = state.through_run_seq.saturating_add(1);
        let offset_ms = state
            .start_instant
            .map(|inst| u64::try_from(inst.elapsed().as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let start_ns = state
            .start_time_unix_nano
            .saturating_add(offset_ms.saturating_mul(1_000_000));
        let clean_name = scrub_text(name, &state.dynamic_secrets);
        let clean_attrs = attributes
            .into_iter()
            .filter(|(k, _)| k.starts_with("gen_ai.") || k.starts_with("soma."))
            .map(|(k, v)| (k, scrub_json_value(&v, &state.dynamic_secrets)))
            .collect();
        let record = TraceWalRecord::Start {
            schema_version: TRACE_WAL_SCHEMA_VERSION,
            run_id,
            step_id,
            run_seq,
            source_event_id,
            parent_step_id,
            kind,
            name: clean_name,
            started_at_ms: state.started_at_ms.saturating_add(offset_ms),
            offset_ms,
            start_time_unix_nano: start_ns,
            input_content_type,
            result_content_type,
            attributes: clean_attrs,
        };
        let encoded_len = serde_json::to_vec(&record)
            .map(|b| (b.len() + 1) as u64)
            .unwrap_or(0);
        // Reserve headroom for all live runs' closing records plus this new step's Finish
        // (including usage metrics headroom for Model steps).
        let step_finish_reserve = if kind == TraceStepKind::Model {
            MODEL_FINISH_RESERVE_BYTES
        } else {
            FINISH_RESERVE_BYTES
        };
        let headroom = live_terminal_headroom(&runs).saturating_add(step_finish_reserve);
        if !self
            .reserve_wal_space(&mut runs, encoded_len.saturating_add(headroom))
            .await
        {
            let update = runs
                .get(&run_id)
                .and_then(|state| (state.coverage != TraceCoverage::Partial).then_some(()));
            if update.is_some() {
                let cov_rec = TraceWalRecord::Coverage {
                    schema_version: TRACE_WAL_SCHEMA_VERSION,
                    run_id,
                    coverage: TraceCoverage::Partial,
                };
                let cov_len = serde_json::to_vec(&cov_rec)
                    .map(|b| (b.len() + 1) as u64)
                    .unwrap_or(0);
                let cov_headroom =
                    live_terminal_headroom(&runs).saturating_sub(COVERAGE_RESERVE_BYTES);
                let persisted_cov = if self
                    .reserve_wal_space(&mut runs, cov_len.saturating_add(cov_headroom))
                    .await
                    && let Some(state) = runs.get_mut(&run_id)
                    && let Ok(n) = self.append_wal_line(run_id, &cov_rec)
                {
                    state.wal_size_bytes = state.wal_size_bytes.saturating_add(n);
                    true
                } else {
                    false
                };
                let summary_update = runs.get_mut(&run_id).map(|state| {
                    state.coverage = TraceCoverage::Partial;
                    if persisted_cov {
                        state.summary_revision = state.summary_revision.saturating_add(1);
                    }
                    (state.through_run_seq, state.build_summary())
                });
                drop(runs);
                if let Some((through_run_seq, summary)) = summary_update
                    && let Some(tx) = self.channels.read().await.get(&run_id)
                {
                    let _ = tx.send(TraceLiveUpdate::Summary {
                        through_run_seq,
                        summary,
                    });
                }
            }
            return None;
        }
        let state = runs.get_mut(&run_id)?;
        match self.append_wal_line(run_id, &record) {
            Ok(n) => state.wal_size_bytes = state.wal_size_bytes.saturating_add(n),
            Err(_) => {
                // Fail closed: never advance run_seq or publish state beyond durable WAL.
                state.wal_failed = true;
                state.coverage = TraceCoverage::Partial;
                state.summary_revision = state.summary_revision.saturating_add(1);
                return None;
            }
        }
        let mutation = state.apply_record(&record)?;
        let summary = state.build_summary();
        drop(runs);
        if let Some(tx) = self.channels.read().await.get(&run_id) {
            let _ = tx.send(TraceLiveUpdate::Step {
                mutation: mutation.clone(),
                summary,
            });
        }
        Some(mutation)
    }

    /// Appends raw payload data to an open step field through its stateful `StreamingScrubber`.
    pub async fn record_step_chunk(
        &self,
        run_id: RunId,
        step_id: Uuid,
        source_event_id: Option<String>,
        field: TracePayloadField,
        content_type: TraceContentType,
        raw_chunk: &str,
    ) -> Option<RunStepMutation> {
        let mut runs = self.runs.write().await;
        let state = runs.get_mut(&run_id)?;
        if state.status != TraceRunStatus::Running {
            return None;
        }
        if let Some(sid) = &source_event_id
            && state.seen_source_event_ids.contains(sid)
        {
            return None;
        }
        let step_status = state.steps.get(&step_id)?.span.status;
        if step_status != TraceStepStatus::Running {
            let needs_transition = state.coverage != TraceCoverage::Partial;
            if needs_transition {
                state.coverage = TraceCoverage::Partial;
                state.summary_revision = state.summary_revision.saturating_add(1);
                let cov_rec = TraceWalRecord::Coverage {
                    schema_version: TRACE_WAL_SCHEMA_VERSION,
                    run_id,
                    coverage: TraceCoverage::Partial,
                };
                let encoded_len = serde_json::to_vec(&cov_rec)
                    .map(|b| (b.len() + 1) as u64)
                    .unwrap_or(0);
                let headroom = live_terminal_headroom(&runs);
                if self
                    .reserve_wal_space(&mut runs, encoded_len.saturating_add(headroom))
                    .await
                    && let Some(state) = runs.get_mut(&run_id)
                    && let Ok(n) = self.append_wal_line(run_id, &cov_rec)
                {
                    state.wal_size_bytes = state.wal_size_bytes.saturating_add(n);
                }
                let update = runs
                    .get(&run_id)
                    .map(|s| (s.through_run_seq, s.build_summary()));
                drop(runs);
                if let Some((through_run_seq, summary)) = update
                    && let Some(tx) = self.channels.read().await.get(&run_id)
                {
                    let _ = tx.send(TraceLiveUpdate::Summary {
                        through_run_seq,
                        summary,
                    });
                }
            }
            return None;
        }
        let (clean, byte_offset) = {
            let folded = state.steps.get_mut(&step_id)?;
            let dropped = match field {
                TracePayloadField::Input => folded.input_dropped,
                TracePayloadField::Result => folded.result_dropped,
            };
            if dropped {
                return None;
            }
            let (scrubber, buf) = match field {
                TracePayloadField::Input => (&mut folded.input_scrubber, &folded.input_bytes),
                TracePayloadField::Result => (&mut folded.result_scrubber, &folded.result_bytes),
            };
            let clean = scrubber.push_str(raw_chunk);
            (clean, buf.len() as u64)
        };
        if clean.is_empty() {
            if let Some(sid) = source_event_id {
                state.seen_source_event_ids.insert(sid);
            }
            return None;
        }
        let run_seq = state.through_run_seq.saturating_add(1);
        let record = TraceWalRecord::Chunk {
            schema_version: TRACE_WAL_SCHEMA_VERSION,
            run_id,
            step_id,
            run_seq,
            source_event_id,
            field,
            content_type,
            byte_offset,
            data: clean,
        };
        let encoded_len = serde_json::to_vec(&record)
            .map(|b| (b.len() + 1) as u64)
            .unwrap_or(0);
        // Reserve headroom for closing all live open steps and writing their run_ends.
        let headroom = live_terminal_headroom(&runs);
        if !self
            .reserve_wal_space(&mut runs, encoded_len.saturating_add(headroom))
            .await
        {
            let needs_transition = runs.get_mut(&run_id).is_some_and(|state| {
                if let Some(folded) = state.steps.get_mut(&step_id) {
                    match field {
                        TracePayloadField::Input => {
                            folded.input_dropped = true;
                            folded.span.input.complete = false;
                        }
                        TracePayloadField::Result => {
                            folded.result_dropped = true;
                            folded.span.result.complete = false;
                        }
                    }
                }
                state.coverage != TraceCoverage::Partial
            });
            if needs_transition {
                let cov_rec = TraceWalRecord::Coverage {
                    schema_version: TRACE_WAL_SCHEMA_VERSION,
                    run_id,
                    coverage: TraceCoverage::Partial,
                };
                let cov_len = serde_json::to_vec(&cov_rec)
                    .map(|b| (b.len() + 1) as u64)
                    .unwrap_or(0);
                let cov_headroom =
                    live_terminal_headroom(&runs).saturating_sub(COVERAGE_RESERVE_BYTES);
                let persisted_cov = if self
                    .reserve_wal_space(&mut runs, cov_len.saturating_add(cov_headroom))
                    .await
                    && let Some(state) = runs.get_mut(&run_id)
                    && let Ok(n) = self.append_wal_line(run_id, &cov_rec)
                {
                    state.wal_size_bytes = state.wal_size_bytes.saturating_add(n);
                    true
                } else {
                    false
                };
                let update = runs.get_mut(&run_id).map(|state| {
                    state.coverage = TraceCoverage::Partial;
                    if persisted_cov {
                        state.summary_revision = state.summary_revision.saturating_add(1);
                    }
                    (state.through_run_seq, state.build_summary())
                });
                drop(runs);
                if let Some((through_run_seq, summary)) = update
                    && let Some(tx) = self.channels.read().await.get(&run_id)
                {
                    let _ = tx.send(TraceLiveUpdate::Summary {
                        through_run_seq,
                        summary,
                    });
                }
            }
            return None;
        }
        let state = runs.get_mut(&run_id)?;
        match self.append_wal_line(run_id, &record) {
            Ok(n) => state.wal_size_bytes = state.wal_size_bytes.saturating_add(n),
            Err(_) => {
                // Fail closed: never advance run_seq or publish state beyond durable WAL.
                state.wal_failed = true;
                state.coverage = TraceCoverage::Partial;
                state.summary_revision = state.summary_revision.saturating_add(1);
                return None;
            }
        }
        let mutation = state.apply_record(&record)?;
        let summary = state.build_summary();
        drop(runs);
        if let Some(tx) = self.channels.read().await.get(&run_id) {
            let _ = tx.send(TraceLiveUpdate::Step {
                mutation: mutation.clone(),
                summary,
            });
        }
        Some(mutation)
    }

    /// Flushes any buffered scrubber bytes on a step and seals it with `finish`.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_step_finish(
        &self,
        run_id: RunId,
        step_id: Uuid,
        source_event_id: Option<String>,
        status: TraceStepStatus,
        explicit_duration_ms: Option<u64>,
        attributes: BTreeMap<String, serde_json::Value>,
        events: Vec<OtelSpanEvent>,
        usage: Option<StepUsageMetrics>,
        counters: Option<StepWorkCounters>,
    ) -> Option<RunStepMutation> {
        let mut runs = self.runs.write().await;
        let state = runs.get_mut(&run_id)?;
        if state.status != TraceRunStatus::Running {
            return None;
        }
        if let Some(sid) = &source_event_id
            && state.seen_source_event_ids.contains(sid)
        {
            return None;
        }
        if state.steps.get(&step_id)?.span.status != TraceStepStatus::Running {
            return None;
        }
        // Flush pending scrubber tails before sealing (discarding tails on dropped fields).
        let (
            flushed_in,
            flushed_res,
            in_ct,
            res_ct,
            in_off,
            res_off,
            start_ns,
            offset_ms,
            in_dropped,
            res_dropped,
        ) = {
            let folded = state.steps.get_mut(&step_id)?;
            let fi = if folded.input_dropped {
                String::new()
            } else {
                folded.input_scrubber.finish()
            };
            let fr = if folded.result_dropped {
                String::new()
            } else {
                folded.result_scrubber.finish()
            };
            (
                fi,
                fr,
                folded.span.input.content_type,
                folded.span.result.content_type,
                folded.input_bytes.len() as u64,
                folded.result_bytes.len() as u64,
                folded.span.start_time_unix_nano,
                folded.span.offset_ms,
                folded.input_dropped,
                folded.result_dropped,
            )
        };
        let mut emitted = Vec::new();
        for (field, ct, off, data) in [
            (TracePayloadField::Input, in_ct, in_off, flushed_in),
            (TracePayloadField::Result, res_ct, res_off, flushed_res),
        ] {
            if !data.is_empty() {
                let seq = runs.get(&run_id)?.through_run_seq.saturating_add(1);
                let chunk_rec = TraceWalRecord::Chunk {
                    schema_version: TRACE_WAL_SCHEMA_VERSION,
                    run_id,
                    step_id,
                    run_seq: seq,
                    source_event_id: None,
                    field,
                    content_type: ct,
                    byte_offset: off,
                    data,
                };
                let encoded_len = serde_json::to_vec(&chunk_rec)
                    .map(|b| (b.len() + 1) as u64)
                    .unwrap_or(0);
                let headroom = live_terminal_headroom(&runs);
                if !self
                    .reserve_wal_space(&mut runs, encoded_len.saturating_add(headroom))
                    .await
                {
                    if let Some(state) = runs.get_mut(&run_id) {
                        if let Some(folded) = state.steps.get_mut(&step_id) {
                            match field {
                                TracePayloadField::Input => {
                                    folded.input_dropped = true;
                                    folded.span.input.complete = false;
                                }
                                TracePayloadField::Result => {
                                    folded.result_dropped = true;
                                    folded.span.result.complete = false;
                                }
                            }
                        }
                        if state.coverage != TraceCoverage::Partial {
                            state.coverage = TraceCoverage::Partial;
                        }
                    }
                    continue;
                }
                let state = runs.get_mut(&run_id)?;
                match self.append_wal_line(run_id, &chunk_rec) {
                    Ok(n) => {
                        state.wal_size_bytes = state.wal_size_bytes.saturating_add(n);
                        if let Some(m) = state.apply_record(&chunk_rec) {
                            emitted.push(m);
                        }
                    }
                    Err(_) => {
                        state.wal_failed = true;
                        state.coverage = TraceCoverage::Partial;
                        state.summary_revision = state.summary_revision.saturating_add(1);
                        return None;
                    }
                }
            }
        }
        let state = runs.get_mut(&run_id)?;
        // Re-read gap flags after flushing tails so a rejected tail is persisted as dropped.
        let (in_dropped, res_dropped) = state
            .steps
            .get(&step_id)
            .map_or((in_dropped, res_dropped), |f| {
                (f.input_dropped, f.result_dropped)
            });
        let duration_ms = match explicit_duration_ms {
            Some(d) => Some(d),
            None if status == TraceStepStatus::Interrupted => None,
            None => state.start_instant.map(|inst| {
                let now_ms = u64::try_from(inst.elapsed().as_millis()).unwrap_or(u64::MAX);
                now_ms.saturating_sub(offset_ms)
            }),
        };
        let end_time_unix_nano =
            duration_ms.map(|d| start_ns.saturating_add(d.saturating_mul(1_000_000)));
        let run_seq = state.through_run_seq.saturating_add(1);
        let clean_attrs = attributes
            .into_iter()
            .filter(|(k, _)| k.starts_with("gen_ai.") || k.starts_with("soma."))
            .map(|(k, v)| (k, scrub_json_value(&v, &state.dynamic_secrets)))
            .collect();
        let mut record = TraceWalRecord::Finish {
            schema_version: TRACE_WAL_SCHEMA_VERSION,
            run_id,
            step_id,
            run_seq,
            source_event_id,
            status,
            duration_ms,
            end_time_unix_nano,
            attributes: clean_attrs,
            events,
            usage,
            counters,
            input_dropped: in_dropped,
            result_dropped: res_dropped,
        };
        let encoded_len = serde_json::to_vec(&record)
            .map(|b| (b.len() + 1) as u64)
            .unwrap_or(0);
        let step_finish_reserve = state
            .steps
            .get(&step_id)
            .filter(|s| s.span.kind == TraceStepKind::Model)
            .map_or(FINISH_RESERVE_BYTES, |_| MODEL_FINISH_RESERVE_BYTES);
        // Reserve room for other live runs' closing records (minus this step's own Finish reserve).
        let other_headroom = live_terminal_headroom(&runs).saturating_sub(step_finish_reserve);
        if !self
            .reserve_wal_space(&mut runs, encoded_len.saturating_add(other_headroom))
            .await
        {
            // Fall back to a compact Finish record (dropping optional attributes, events, and
            // variable-length source_event_id) so the step preserves its known status durably.
            if let TraceWalRecord::Finish {
                source_event_id,
                attributes,
                events,
                ..
            } = &mut record
            {
                *source_event_id = None;
                attributes.clear();
                events.clear();
            }
            let compact_len = serde_json::to_vec(&record)
                .map(|b| (b.len() + 1) as u64)
                .unwrap_or(0);
            if !self
                .reserve_wal_space(&mut runs, compact_len.saturating_add(other_headroom))
                .await
            {
                let update = runs.get_mut(&run_id).map(|state| {
                    state.coverage = TraceCoverage::Partial;
                    state.summary_revision = state.summary_revision.saturating_add(1);
                    (state.through_run_seq, state.build_summary())
                });
                drop(runs);
                if let Some((through_run_seq, summary)) = update
                    && let Some(tx) = self.channels.read().await.get(&run_id)
                {
                    let _ = tx.send(TraceLiveUpdate::Summary {
                        through_run_seq,
                        summary,
                    });
                }
                return None;
            }
            if let Some(state) = runs.get_mut(&run_id) {
                state.coverage = worse_coverage(state.coverage, TraceCoverage::Partial);
            }
        }
        let state = runs.get_mut(&run_id)?;
        match self.append_wal_line(run_id, &record) {
            Ok(n) => state.wal_size_bytes = state.wal_size_bytes.saturating_add(n),
            Err(_) => {
                // Fail closed: never advance run_seq or publish finish beyond durable WAL.
                state.wal_failed = true;
                state.coverage = TraceCoverage::Partial;
                state.summary_revision = state.summary_revision.saturating_add(1);
                return None;
            }
        }
        let mutation = state.apply_record(&record)?;
        let summary = state.build_summary();
        drop(runs);
        if let Some(tx) = self.channels.read().await.get(&run_id) {
            for m in emitted {
                let _ = tx.send(TraceLiveUpdate::Step {
                    mutation: m,
                    summary: summary.clone(),
                });
            }
            let _ = tx.send(TraceLiveUpdate::Step {
                mutation: mutation.clone(),
                summary,
            });
        }
        Some(mutation)
    }

    /// Downgrades coverage for a run (e.g. console-only or uncorrelated harness event).
    pub async fn mark_coverage(&self, run_id: RunId, coverage: TraceCoverage) {
        let mut runs = self.runs.write().await;
        let Some(state) = runs.get_mut(&run_id) else {
            return;
        };
        if state.status != TraceRunStatus::Running {
            return;
        }
        let record = TraceWalRecord::Coverage {
            schema_version: TRACE_WAL_SCHEMA_VERSION,
            run_id,
            coverage,
        };
        let encoded_len = serde_json::to_vec(&record)
            .map(|b| (b.len() + 1) as u64)
            .unwrap_or(0);
        let headroom =
            if state.coverage == TraceCoverage::Complete && coverage != TraceCoverage::Complete {
                live_terminal_headroom(&runs).saturating_sub(COVERAGE_RESERVE_BYTES)
            } else {
                live_terminal_headroom(&runs)
            };
        let persisted = if self
            .reserve_wal_space(&mut runs, encoded_len.saturating_add(headroom))
            .await
            && let Some(state) = runs.get_mut(&run_id)
            && let Ok(n) = self.append_wal_line(run_id, &record)
        {
            state.wal_size_bytes = state.wal_size_bytes.saturating_add(n);
            true
        } else {
            false
        };
        let Some(state) = runs.get_mut(&run_id) else {
            return;
        };
        if persisted {
            state.apply_record(&record);
        } else {
            state.coverage = worse_coverage(state.coverage, coverage);
        }
        let summary = state.build_summary();
        let through = state.through_run_seq;
        drop(runs);
        if persisted && let Some(tx) = self.channels.read().await.get(&run_id) {
            let _ = tx.send(TraceLiveUpdate::Summary {
                through_run_seq: through,
                summary,
            });
        }
    }

    /// Finalizes a run trace (`run_end`), durably sealing any still-open steps as
    /// `Interrupted` (unknown end timing, `Partial` coverage) before writing `run_end`.
    pub async fn finish_run(
        &self,
        run_id: RunId,
        status: TraceRunStatus,
        coverage_override: Option<TraceCoverage>,
    ) -> Option<RunTraceSummary> {
        let mut runs = self.runs.write().await;
        let state = runs.get_mut(&run_id)?;
        if state.status != TraceRunStatus::Running {
            return None;
        }
        let open_steps: Vec<Uuid> = state
            .steps
            .values()
            .filter(|s| s.span.status == TraceStepStatus::Running)
            .map(|s| s.span.step_id)
            .collect();
        let mut sealed_muts = Vec::new();
        for open_step_id in open_steps {
            // Flush any buffered scrubber tails before sealing the interrupted step
            // (discarding buffered bytes for any field that already dropped a chunk).
            let (flushed_in, flushed_res, in_ct, res_ct, in_off, res_off, in_dropped, res_dropped) = {
                let Some(folded) = runs.get_mut(&run_id)?.steps.get_mut(&open_step_id) else {
                    continue;
                };
                let fi = if folded.input_dropped {
                    String::new()
                } else {
                    folded.input_scrubber.finish()
                };
                let fr = if folded.result_dropped {
                    String::new()
                } else {
                    folded.result_scrubber.finish()
                };
                (
                    fi,
                    fr,
                    folded.span.input.content_type,
                    folded.span.result.content_type,
                    folded.input_bytes.len() as u64,
                    folded.result_bytes.len() as u64,
                    folded.input_dropped,
                    folded.result_dropped,
                )
            };
            for (field, ct, off, data) in [
                (TracePayloadField::Input, in_ct, in_off, flushed_in),
                (TracePayloadField::Result, res_ct, res_off, flushed_res),
            ] {
                if !data.is_empty() {
                    let seq = runs.get(&run_id)?.through_run_seq.saturating_add(1);
                    let chunk_rec = TraceWalRecord::Chunk {
                        schema_version: TRACE_WAL_SCHEMA_VERSION,
                        run_id,
                        step_id: open_step_id,
                        run_seq: seq,
                        source_event_id: None,
                        field,
                        content_type: ct,
                        byte_offset: off,
                        data,
                    };
                    let encoded_len = serde_json::to_vec(&chunk_rec)
                        .map(|b| (b.len() + 1) as u64)
                        .unwrap_or(0);
                    let headroom = live_terminal_headroom(&runs);
                    if !self
                        .reserve_wal_space(&mut runs, encoded_len.saturating_add(headroom))
                        .await
                    {
                        if let Some(state) = runs.get_mut(&run_id) {
                            if let Some(folded) = state.steps.get_mut(&open_step_id) {
                                match field {
                                    TracePayloadField::Input => {
                                        folded.input_dropped = true;
                                        folded.span.input.complete = false;
                                    }
                                    TracePayloadField::Result => {
                                        folded.result_dropped = true;
                                        folded.span.result.complete = false;
                                    }
                                }
                            }
                            state.coverage = worse_coverage(state.coverage, TraceCoverage::Partial);
                            state.otlp_export_coverage = Some(TraceCoverage::Partial);
                        }
                        continue;
                    }
                    let state = runs.get_mut(&run_id)?;
                    if let Ok(n) = self.append_wal_line(run_id, &chunk_rec) {
                        state.wal_size_bytes = state.wal_size_bytes.saturating_add(n);
                        if let Some(m) = state.apply_record(&chunk_rec) {
                            sealed_muts.push(m);
                        }
                    }
                }
            }
            let state = runs.get_mut(&run_id)?;
            // Re-read gap flags after flushing tails so a rejected tail is persisted as dropped.
            let (in_dropped, res_dropped) = state
                .steps
                .get(&open_step_id)
                .map_or((in_dropped, res_dropped), |f| {
                    (f.input_dropped, f.result_dropped)
                });
            let seq = state.through_run_seq.saturating_add(1);
            let fin_rec = TraceWalRecord::Finish {
                schema_version: TRACE_WAL_SCHEMA_VERSION,
                run_id,
                step_id: open_step_id,
                run_seq: seq,
                source_event_id: None,
                status: TraceStepStatus::Interrupted,
                duration_ms: None,
                end_time_unix_nano: None,
                attributes: BTreeMap::new(),
                events: Vec::new(),
                usage: None,
                counters: None,
                input_dropped: in_dropped,
                result_dropped: res_dropped,
            };
            let encoded_len = serde_json::to_vec(&fin_rec)
                .map(|b| (b.len() + 1) as u64)
                .unwrap_or(0);
            let other_headroom = live_terminal_headroom(&runs).saturating_sub(FINISH_RESERVE_BYTES);
            if !self
                .reserve_wal_space(&mut runs, encoded_len.saturating_add(other_headroom))
                .await
            {
                if let Some(state) = runs.get_mut(&run_id) {
                    state.coverage = worse_coverage(state.coverage, TraceCoverage::Partial);
                    state.otlp_export_coverage = Some(TraceCoverage::Partial);
                }
                continue;
            }
            let state = runs.get_mut(&run_id)?;
            match self.append_wal_line(run_id, &fin_rec) {
                Ok(n) => {
                    state.wal_size_bytes = state.wal_size_bytes.saturating_add(n);
                    if let Some(m) = state.apply_record(&fin_rec) {
                        sealed_muts.push(m);
                    }
                    state.coverage = worse_coverage(state.coverage, TraceCoverage::Partial);
                    state.otlp_export_coverage = Some(TraceCoverage::Partial);
                }
                Err(_) => {
                    state.wal_failed = true;
                    state.coverage = TraceCoverage::Partial;
                    state.summary_revision = state.summary_revision.saturating_add(1);
                    return None;
                }
            }
        }
        let state = runs.get_mut(&run_id)?;
        let total_ms = state
            .start_instant
            .map(|inst| u64::try_from(inst.elapsed().as_millis()).unwrap_or(u64::MAX));
        let cov = coverage_override
            .map(|c| worse_coverage(state.coverage, c))
            .unwrap_or(state.coverage);
        let has_unknown_end = state
            .steps
            .values()
            .any(|s| s.span.end_time_unix_nano.is_none());
        let otlp_cov = if has_unknown_end {
            Some(TraceCoverage::Partial)
        } else {
            state.otlp_export_coverage
        };
        let record = TraceWalRecord::RunEnd {
            schema_version: TRACE_WAL_SCHEMA_VERSION,
            run_id,
            status,
            total_ms,
            finished_at_ms: now_unix_ms(),
            coverage: cov,
            otlp_export_coverage: otlp_cov,
            authoritative_cost_usd_micros: state.authoritative_cost_usd_micros,
            authoritative_cost_reported: state.authoritative_cost_reported,
            summary_revision: Some(state.summary_revision.saturating_add(1)),
        };
        let encoded_len = serde_json::to_vec(&record)
            .map(|b| (b.len() + 1) as u64)
            .unwrap_or(0);
        let other_headroom = live_terminal_headroom(&runs).saturating_sub(RUN_END_RESERVE_BYTES);
        if !self
            .reserve_wal_space(&mut runs, encoded_len.saturating_add(other_headroom))
            .await
        {
            // Do not append past max_bytes; seal in memory as Partial so late writes are rejected.
            let state = runs.get_mut(&run_id)?;
            state.status = status;
            state.finished_at_ms = Some(now_unix_ms());
            state.coverage = TraceCoverage::Partial;
            state.otlp_export_coverage = Some(TraceCoverage::Partial);
            state.summary_revision = state.summary_revision.saturating_add(1);
            let summary = state.build_summary();
            let through = state.through_run_seq;
            drop(runs);
            if let Some(tx) = self.channels.read().await.get(&run_id) {
                for m in sealed_muts {
                    let _ = tx.send(TraceLiveUpdate::Step {
                        mutation: m,
                        summary: summary.clone(),
                    });
                }
                let _ = tx.send(TraceLiveUpdate::Summary {
                    through_run_seq: through,
                    summary: summary.clone(),
                });
            }
            return Some(summary);
        }
        let state = runs.get_mut(&run_id)?;
        match self.append_wal_line(run_id, &record) {
            Ok(n) => state.wal_size_bytes = state.wal_size_bytes.saturating_add(n),
            Err(_) => {
                // Fail closed: never advance status or broadcast beyond durable WAL.
                state.wal_failed = true;
                state.coverage = TraceCoverage::Partial;
                state.summary_revision = state.summary_revision.saturating_add(1);
                return None;
            }
        }
        state.apply_record(&record);
        let summary = state.build_summary();
        let through = state.through_run_seq;
        drop(runs);
        if let Some(tx) = self.channels.read().await.get(&run_id) {
            for m in sealed_muts {
                let _ = tx.send(TraceLiveUpdate::Step {
                    mutation: m,
                    summary: summary.clone(),
                });
            }
            let _ = tx.send(TraceLiveUpdate::Summary {
                through_run_seq: through,
                summary: summary.clone(),
            });
        }
        Some(summary)
    }

    /// Reads a cloned snapshot of a run's trace state, enforcing retention at read time.
    pub async fn get_state(&self, run_id: RunId) -> Option<RunTraceState> {
        let _ = self.enforce_retention().await;
        self.runs.read().await.get(&run_id).cloned()
    }

    /// Returns tombstone provenance if the run was expired/evicted.
    pub async fn get_expired_tombstone(
        &self,
        run_id: RunId,
    ) -> Option<(TraceProvenance, String, u64)> {
        let map = self.tombstones.read().await;
        map.get(&run_id).map(|t| {
            (
                t.provenance.clone(),
                t.trace_id.clone(),
                t.retention_generation,
            )
        })
    }

    /// Subscribes to live mutations/summaries and returns `(initial_state, receiver)` atomically.
    pub async fn subscribe(
        &self,
        run_id: RunId,
    ) -> Option<(RunTraceState, broadcast::Receiver<TraceLiveUpdate>)> {
        let _ = self.enforce_retention().await;
        let runs = self.runs.read().await;
        let state = runs.get(&run_id)?.clone();
        let mut channels = self.channels.write().await;
        let tx = channels
            .entry(run_id)
            .or_insert_with(|| broadcast::channel(512).0);
        let rx = tx.subscribe();
        Some((state, rx))
    }

    /// Reclaims oldest completed attempts (never live `Running` ones) until `needed` bytes fit
    /// within `self.max_bytes`, returning `false` if live attempts alone exceed the budget.
    async fn reserve_wal_space(
        &self,
        runs: &mut BTreeMap<RunId, RunTraceState>,
        needed: u64,
    ) -> bool {
        let now_ms = now_unix_ms();
        let cutoff_ms = now_ms.saturating_sub(self.retention_secs.saturating_mul(1000));
        let expired: Vec<RunId> = runs
            .values()
            .filter(|s| {
                s.status != TraceRunStatus::Running
                    && s.finished_at_ms.is_some_and(|f| f < cutoff_ms)
            })
            .map(|s| s.run_id)
            .collect();
        for id in expired {
            if let Some(removed) = runs.remove(&id) {
                let mut rgen = self.retention_generation.write().await;
                *rgen = rgen.saturating_add(1);
                let new_gen = *rgen;
                drop(rgen);
                let _ = fs::remove_file(self.wal_path(id));
                let _ = fs::remove_file(self.corrupt_wal_path(id));
                self.tombstones.write().await.insert(
                    id,
                    ExpiredTombstone {
                        provenance: removed.provenance,
                        trace_id: removed.trace_id,
                        retention_generation: new_gen,
                    },
                );
                if let Some(tx) = self.channels.read().await.get(&id) {
                    let _ = tx.send(TraceLiveUpdate::Expired {
                        retention_generation: new_gen,
                    });
                }
            }
        }
        // Fail before evicting any unexpired completed history if live runs + needed cannot fit.
        let live_bytes: u64 = runs
            .values()
            .filter(|s| s.status == TraceRunStatus::Running)
            .map(|s| s.wal_size_bytes)
            .sum();
        if live_bytes.saturating_add(needed) > self.max_bytes {
            return false;
        }
        let _ = self.prune_orphan_quarantines(runs, needed);
        loop {
            let total: u64 = runs.values().map(|s| s.wal_size_bytes).sum();
            if total.saturating_add(needed) <= self.max_bytes {
                return true;
            }
            let oldest = runs
                .values()
                .filter(|s| s.status != TraceRunStatus::Running)
                .min_by_key(|s| (s.finished_at_ms.unwrap_or(s.started_at_ms), s.run_id))
                .map(|s| s.run_id);
            let Some(victim) = oldest else {
                return false;
            };
            if let Some(removed) = runs.remove(&victim) {
                let mut rgen = self.retention_generation.write().await;
                *rgen = rgen.saturating_add(1);
                let new_gen = *rgen;
                drop(rgen);
                let _ = fs::remove_file(self.wal_path(victim));
                let _ = fs::remove_file(self.corrupt_wal_path(victim));
                self.tombstones.write().await.insert(
                    victim,
                    ExpiredTombstone {
                        provenance: removed.provenance,
                        trace_id: removed.trace_id,
                        retention_generation: new_gen,
                    },
                );
                if let Some(tx) = self.channels.read().await.get(&victim) {
                    let _ = tx.send(TraceLiveUpdate::Expired {
                        retention_generation: new_gen,
                    });
                }
            }
        }
    }

    /// Explicitly expires a completed attempt (used by retention and `OBS-03` tests).
    pub async fn expire_run(&self, run_id: RunId) -> bool {
        let mut runs = self.runs.write().await;
        let Some(state) = runs.get(&run_id) else {
            return false;
        };
        if state.status == TraceRunStatus::Running {
            return false;
        }
        let state = runs.remove(&run_id).expect("checked present");
        let mut rgen = self.retention_generation.write().await;
        *rgen = rgen.saturating_add(1);
        let new_gen = *rgen;
        drop(rgen);
        drop(runs);

        let _ = fs::remove_file(self.wal_path(run_id));
        let _ = fs::remove_file(self.corrupt_wal_path(run_id));
        self.tombstones.write().await.insert(
            run_id,
            ExpiredTombstone {
                provenance: state.provenance,
                trace_id: state.trace_id,
                retention_generation: new_gen,
            },
        );
        if let Some(tx) = self.channels.read().await.get(&run_id) {
            let _ = tx.send(TraceLiveUpdate::Expired {
                retention_generation: new_gen,
            });
        }
        true
    }

    /// Enforces `retention_secs` and `max_bytes`, never evicting live `Running` attempts.
    pub async fn enforce_retention(&self) -> usize {
        let mut evicted = {
            let runs = self.runs.read().await;
            self.prune_orphan_quarantines(&runs, 0)
        };
        let now_ms = now_unix_ms();
        let cutoff_ms = now_ms.saturating_sub(self.retention_secs.saturating_mul(1000));
        let to_expire_time: Vec<RunId> = {
            let runs = self.runs.read().await;
            runs.values()
                .filter(|s| {
                    s.status != TraceRunStatus::Running
                        && s.finished_at_ms.is_some_and(|f| f < cutoff_ms)
                })
                .map(|s| s.run_id)
                .collect()
        };
        for id in to_expire_time {
            if self.expire_run(id).await {
                evicted += 1;
            }
        }

        loop {
            let (total_bytes, oldest_completed) = {
                let runs = self.runs.read().await;
                let total: u64 = runs.values().map(|s| s.wal_size_bytes).sum();
                let oldest = runs
                    .values()
                    .filter(|s| s.status != TraceRunStatus::Running)
                    .min_by_key(|s| (s.finished_at_ms.unwrap_or(s.started_at_ms), s.run_id))
                    .map(|s| s.run_id);
                (total, oldest)
            };
            if total_bytes <= self.max_bytes {
                break;
            }
            let Some(victim) = oldest_completed else {
                break;
            };
            if self.expire_run(victim).await {
                evicted += 1;
            } else {
                break;
            }
        }
        evicted
    }
}

const COVERAGE_RESERVE_BYTES: u64 = 90;
const FINISH_RESERVE_BYTES: u64 = 220;
const MODEL_FINISH_RESERVE_BYTES: u64 = 310;
const RUN_END_RESERVE_BYTES: u64 = 190;

fn live_terminal_headroom(runs: &BTreeMap<RunId, RunTraceState>) -> u64 {
    runs.values()
        .filter(|s| s.status == TraceRunStatus::Running)
        .map(|s| {
            let open_reserve: u64 = s
                .steps
                .values()
                .filter(|st| st.span.status == TraceStepStatus::Running)
                .map(|st| {
                    if st.span.kind == TraceStepKind::Model {
                        MODEL_FINISH_RESERVE_BYTES
                    } else {
                        FINISH_RESERVE_BYTES
                    }
                })
                .sum();
            let cov_reserve = if s.coverage == TraceCoverage::Complete {
                COVERAGE_RESERVE_BYTES
            } else {
                0
            };
            open_reserve
                .saturating_add(RUN_END_RESERVE_BYTES)
                .saturating_add(cov_reserve)
        })
        .sum()
}

fn parse_quarantine_run_id(name: &str) -> Option<RunId> {
    let stem = name.strip_suffix(".jsonl")?;
    let (id_str, suffix) = stem.split_once(".corrupt")?;
    if !suffix.is_empty()
        && !suffix
            .strip_prefix('.')
            .is_some_and(|ts| !ts.is_empty() && ts.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let uuid = Uuid::parse_str(id_str).ok()?;
    Some(RunId::from_uuid(uuid))
}

fn ensure_private_runs_dir(dir: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runs directory must not be a symlink",
        ));
    }
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    sync_dir(dir)?;
    Ok(())
}

fn open_private_wal_append(path: &Path) -> io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trace WAL path must not be a symlink",
        ));
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc_o_nofollow_cloexec())
        .open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

fn libc_o_nofollow_cloexec() -> i32 {
    // O_NOFOLLOW | O_CLOEXEC on macOS/Linux via rustix.
    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC).bits() as i32
}

fn recover_single_wal(
    runs_dir: &Path,
    path: &Path,
    run_id: RunId,
    incarnation_id: &str,
) -> io::Result<RunTraceState> {
    let mut bytes = Vec::new();
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nofollow_cloexec())
        .open(path)?;
    file.read_to_end(&mut bytes)?;
    drop(file);

    // Discard incomplete final line (missing trailing newline).
    let mut valid_len = bytes.len();
    if let Some(last_nl) = bytes.iter().rposition(|&b| b == b'\n') {
        if last_nl + 1 < bytes.len() {
            valid_len = last_nl + 1;
        }
    } else if !bytes.is_empty() {
        valid_len = 0;
    }

    let mut state = RunTraceState::new(
        run_id,
        TraceProvenance::default(),
        0,
        0,
        None,
        Vec::new(),
        1,
    );
    let mut saw_corrupt_interior = false;
    let mut saw_run_start = false;
    let mut saw_run_end = false;
    let mut recovered_from_other_incarnation = false;
    let mut expected_seq = 1u64;

    let mut valid_prefix_len = 0usize;
    let mut pos = 0usize;
    let slice = &bytes[..valid_len];
    while pos < slice.len() {
        let line_end = slice[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(slice.len(), |rel| pos + rel);
        let next_pos = (line_end + 1).min(slice.len());
        let line = &slice[pos..line_end];
        if line.is_empty() {
            pos = next_pos;
            valid_prefix_len = pos;
            continue;
        }
        match serde_json::from_slice::<TraceWalRecord>(line) {
            Ok(rec) => {
                let rec_seq = match &rec {
                    TraceWalRecord::Start { run_seq, .. }
                    | TraceWalRecord::Chunk { run_seq, .. }
                    | TraceWalRecord::Finish { run_seq, .. } => Some(*run_seq),
                    _ => None,
                };
                if let Some(seq) = rec_seq {
                    if seq != expected_seq {
                        saw_corrupt_interior = true;
                        state.coverage = TraceCoverage::Partial;
                        break;
                    }
                    expected_seq = expected_seq.saturating_add(1);
                }
                if let TraceWalRecord::RunStart {
                    incarnation_id: inc,
                    ..
                } = &rec
                {
                    saw_run_start = true;
                    if inc != incarnation_id {
                        recovered_from_other_incarnation = true;
                    }
                }
                if let TraceWalRecord::RunEnd { .. } = &rec {
                    saw_run_end = true;
                }
                let applied = state.apply_record(&rec);
                if rec_seq.is_some() && applied.is_none() {
                    saw_corrupt_interior = true;
                    state.coverage = TraceCoverage::Partial;
                    break;
                }
                pos = next_pos;
                valid_prefix_len = pos;
            }
            Err(_) => {
                saw_corrupt_interior = true;
                state.coverage = TraceCoverage::Partial;
                break;
            }
        }
    }

    if !saw_run_start {
        // Move unreadable/headerless journals out of the active path so restarts do not retry
        // them indefinitely.
        let corrupt_path = runs_dir.join(format!("{}.corrupt.jsonl", run_id.as_uuid()));
        if !corrupt_path.exists() {
            let _ = fs::rename(path, &corrupt_path);
            let _ = fs::set_permissions(&corrupt_path, fs::Permissions::from_mode(0o600));
        } else {
            let _ = fs::remove_file(path);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trace WAL missing run_start header",
        ));
    }

    if saw_corrupt_interior {
        // Quarantine the original damaged WAL once at a deterministic path (idempotent across
        // restarts), then truncate the active WAL to the validated contiguous prefix.
        let corrupt_path = runs_dir.join(format!("{}.corrupt.jsonl", run_id.as_uuid()));
        if !corrupt_path.exists() {
            let _ = fs::copy(path, &corrupt_path);
            let _ = fs::set_permissions(&corrupt_path, fs::Permissions::from_mode(0o600));
        }
        valid_len = valid_prefix_len;
        let f = OpenOptions::new()
            .write(true)
            .custom_flags(libc_o_nofollow_cloexec())
            .open(path)?;
        f.set_len(valid_len as u64)?;
        f.sync_all()?;
        sync_dir(runs_dir)?;
    } else if valid_len < bytes.len() {
        let f = OpenOptions::new()
            .write(true)
            .custom_flags(libc_o_nofollow_cloexec())
            .open(path)?;
        f.set_len(valid_len as u64)?;
        f.sync_all()?;
        sync_dir(runs_dir)?;
    }

    // Seal any abandoned open steps from a crashed incarnation as Interrupted with unknown end timing
    // and persist the sealed records to the WAL before exposing recovered state.
    let mut final_wal_len = valid_len as u64;
    if (recovered_from_other_incarnation || saw_corrupt_interior) && !saw_run_end {
        let open_steps: Vec<Uuid> = state
            .steps
            .values()
            .filter(|s| s.span.status == TraceStepStatus::Running)
            .map(|s| s.span.step_id)
            .collect();
        let mut wal_append_buf = Vec::new();
        for step_id in open_steps {
            let seq = state.through_run_seq.saturating_add(1);
            let rec = TraceWalRecord::Finish {
                schema_version: TRACE_WAL_SCHEMA_VERSION,
                run_id,
                step_id,
                run_seq: seq,
                source_event_id: None,
                status: TraceStepStatus::Interrupted,
                duration_ms: None,
                end_time_unix_nano: None,
                attributes: BTreeMap::new(),
                events: Vec::new(),
                usage: None,
                counters: None,
                input_dropped: true,
                result_dropped: true,
            };
            if let Ok(mut line) = serde_json::to_vec(&rec) {
                line.push(b'\n');
                wal_append_buf.extend_from_slice(&line);
            }
            state.apply_record(&rec);
            state.coverage = TraceCoverage::Partial;
            state.otlp_export_coverage = Some(TraceCoverage::Partial);
        }
        if state.status == TraceRunStatus::Running {
            let end_rec = TraceWalRecord::RunEnd {
                schema_version: TRACE_WAL_SCHEMA_VERSION,
                run_id,
                status: TraceRunStatus::Interrupted,
                total_ms: state.total_ms,
                finished_at_ms: now_unix_ms(),
                coverage: TraceCoverage::Partial,
                otlp_export_coverage: Some(TraceCoverage::Partial),
                authoritative_cost_usd_micros: state.authoritative_cost_usd_micros,
                authoritative_cost_reported: state.authoritative_cost_reported,
                summary_revision: Some(state.summary_revision.saturating_add(1)),
            };
            if let Ok(mut line) = serde_json::to_vec(&end_rec) {
                line.push(b'\n');
                wal_append_buf.extend_from_slice(&line);
            }
            state.apply_record(&end_rec);
        }
        if !wal_append_buf.is_empty()
            && let Ok(mut f) = open_private_wal_append(path)
        {
            let _ = f.write_all(&wal_append_buf);
            let _ = f.sync_all();
            let _ = sync_dir(runs_dir);
            final_wal_len = final_wal_len.saturating_add(wal_append_buf.len() as u64);
        }
    }

    let corrupt_path = runs_dir.join(format!("{}.corrupt.jsonl", run_id.as_uuid()));
    let corrupt_len = fs::metadata(&corrupt_path).map(|m| m.len()).unwrap_or(0);
    state.wal_size_bytes = final_wal_len.saturating_add(corrupt_len);
    Ok(state)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn now_unix_nano() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn obs_02_interval_union_slowest_usage_and_cost_math() {
        let dir = tempfile_tempdir();
        let mgr = TraceJournalManager::open(
            &dir,
            DEFAULT_RETENTION_SECS,
            DEFAULT_MAX_TRACE_BYTES,
            [7u8; 32],
        )
        .unwrap();
        let run_id = RunId::from_uuid(Uuid::from_u128(0xabc));
        mgr.start_run(run_id, TraceProvenance::default(), vec![])
            .await;

        let model_id = Uuid::from_u128(1);
        let tool1_id = Uuid::from_u128(2);
        let tool2_id = Uuid::from_u128(3);

        // Construct deterministic intervals: total = 110_000 ms
        // model [0, 60_000), tool1 [50_000, 100_000), tool2 [70_000, 110_000)
        {
            let mut runs = mgr.runs.write().await;
            let state = runs.get_mut(&run_id).unwrap();
            state.apply_record(&TraceWalRecord::Start {
                schema_version: 1,
                run_id,
                step_id: model_id,
                run_seq: 1,
                source_event_id: Some("m-start".to_owned()),
                parent_step_id: None,
                kind: TraceStepKind::Model,
                name: "llm".to_owned(),
                started_at_ms: 0,
                offset_ms: 0,
                start_time_unix_nano: 0,
                input_content_type: TraceContentType::TextPlain,
                result_content_type: TraceContentType::TextPlain,
                attributes: BTreeMap::new(),
            });
            state.apply_record(&TraceWalRecord::Finish {
                schema_version: 1,
                run_id,
                step_id: model_id,
                run_seq: 2,
                source_event_id: Some("m-fin".to_owned()),
                status: TraceStepStatus::Succeeded,
                duration_ms: Some(60_000),
                end_time_unix_nano: Some(60_000_000_000),
                attributes: BTreeMap::new(),
                events: Vec::new(),
                usage: Some(StepUsageMetrics {
                    tokens_in: Some(1000),
                    tokens_out: Some(200),
                    tokens_cached: Some(970),
                    cost_usd_micros: Some(0),
                    billable: true,
                }),
                counters: None,
                input_dropped: false,
                result_dropped: false,
            });
            state.apply_record(&TraceWalRecord::Start {
                schema_version: 1,
                run_id,
                step_id: tool1_id,
                run_seq: 3,
                source_event_id: Some("t1-start".to_owned()),
                parent_step_id: None,
                kind: TraceStepKind::Tool,
                name: "exec".to_owned(),
                started_at_ms: 50_000,
                offset_ms: 50_000,
                start_time_unix_nano: 50_000_000_000,
                input_content_type: TraceContentType::TextPlain,
                result_content_type: TraceContentType::TextPlain,
                attributes: BTreeMap::new(),
            });
            state.apply_record(&TraceWalRecord::Finish {
                schema_version: 1,
                run_id,
                step_id: tool1_id,
                run_seq: 4,
                source_event_id: Some("t1-fin".to_owned()),
                status: TraceStepStatus::Succeeded,
                duration_ms: Some(50_000),
                end_time_unix_nano: Some(100_000_000_000),
                attributes: BTreeMap::new(),
                events: Vec::new(),
                usage: None,
                counters: None,
                input_dropped: false,
                result_dropped: false,
            });
            state.apply_record(&TraceWalRecord::Start {
                schema_version: 1,
                run_id,
                step_id: tool2_id,
                run_seq: 5,
                source_event_id: Some("t2-start".to_owned()),
                parent_step_id: None,
                kind: TraceStepKind::Tool,
                name: "patch".to_owned(),
                started_at_ms: 70_000,
                offset_ms: 70_000,
                start_time_unix_nano: 70_000_000_000,
                input_content_type: TraceContentType::TextPlain,
                result_content_type: TraceContentType::TextPlain,
                attributes: BTreeMap::new(),
            });
            state.apply_record(&TraceWalRecord::Finish {
                schema_version: 1,
                run_id,
                step_id: tool2_id,
                run_seq: 6,
                source_event_id: Some("t2-fin".to_owned()),
                status: TraceStepStatus::Succeeded,
                duration_ms: Some(40_000),
                end_time_unix_nano: Some(110_000_000_000),
                attributes: BTreeMap::new(),
                events: Vec::new(),
                usage: None,
                counters: None,
                input_dropped: false,
                result_dropped: false,
            });
            state.apply_record(&TraceWalRecord::RunEnd {
                schema_version: 1,
                run_id,
                status: TraceRunStatus::Succeeded,
                total_ms: Some(110_000),
                finished_at_ms: now_unix_ms(),
                coverage: TraceCoverage::Complete,
                otlp_export_coverage: None,
                authoritative_cost_usd_micros: None,
                authoritative_cost_reported: false,
                summary_revision: None,
            });
        }

        let summary = mgr.get_state(run_id).await.unwrap().build_summary();
        assert_eq!(summary.total_ms, Some(110_000));
        assert_eq!(summary.model_ms, Some(50_000));
        assert_eq!(summary.tools_ms, Some(60_000));
        assert_eq!(summary.slowest_step_id, Some(model_id));
        assert_eq!(summary.tokens_in, Some(1000));
        assert_eq!(summary.tokens_out, Some(200));
        assert_eq!(summary.tokens_cached, Some(970));
        assert_eq!(summary.total_tokens, Some(1200));
        assert_eq!(summary.cached_percent, Some(97));
        assert_eq!(summary.cost_status, CostStatusWire::Reported);
        assert_eq!(summary.cost_usd.as_deref(), Some("0.000000"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unicode_case_insensitive_search_preserves_original_byte_offsets() {
        // 'İ' (2 bytes) lowercases to 'i\u{307}' (3 bytes).
        let text = "İSTANBUL target match";
        let hits = find_case_insensitive_utf8(text, "target");
        assert_eq!(hits.len(), 1);
        let (off, len) = hits[0];
        assert_eq!(&text[off..off + len], "target");
    }

    #[test]
    fn scalar_aligned_payload_paging_reassembles_byte_for_byte() {
        let mut full = String::new();
        for i in 0..4000 {
            full.push_str(&format!("row-{i}-😀-é\n"));
        }
        assert!(full.len() > MAX_PAYLOAD_PAGE_BYTES);
        let mut rebuilt = String::new();
        let mut offset = 0usize;
        loop {
            let (actual, chunk, next) = slice_payload_page(&full, offset, MAX_PAYLOAD_PAGE_BYTES);
            assert_eq!(actual, rebuilt.len());
            rebuilt.push_str(&chunk);
            match next {
                Some(n) => offset = n,
                None => break,
            }
        }
        assert_eq!(rebuilt, full);
    }

    fn tempfile_tempdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("soma-obs-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
