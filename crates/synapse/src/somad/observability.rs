//! OpenTelemetry-aligned structured run observability types for Synapse (`ADR-0014`, `SOMA-SPEC-OBSERVABILITY`).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{RunId, ThreadId};
use crate::somad::CostStatusWire;

/// Completeness of a structured trace or OTLP export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceCoverage {
    /// Every expected lifecycle event and span payload was recorded cleanly.
    Complete,
    /// Some events, timings, or spans were missing, truncated, interrupted, or quarantined.
    Partial,
    /// Only console lines exist or structured capture was unavailable for this attempt.
    Unavailable,
}

/// Overall run status reflected in [`RunTraceSummary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceRunStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
    Expired,
}

/// Semantic kind of a normalized trace span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceStepKind {
    Model,
    Tool,
    Reasoning,
    Subagent,
    Approval,
    Error,
}

/// Lifecycle status of a trace span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceStepStatus {
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}

/// OpenTelemetry span status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OtelSpanStatusCode {
    Unset,
    Ok,
    Error,
}

/// Payload field belonging to a trace span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TracePayloadField {
    Input,
    Result,
}

/// Content type of a sanitized span payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum TraceContentType {
    #[serde(rename = "application/json")]
    ApplicationJson,
    #[serde(rename = "text/plain")]
    TextPlain,
}

/// Mutation operation committed to a run trace journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceMutationOp {
    Start,
    Chunk,
    Finish,
}

/// Field matched by a `search_run_trace` query hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceSearchField {
    Name,
    Command,
    Input,
    Result,
    Reasoning,
}

/// Bounded preview and completeness metadata for a sanitized span payload field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpanPayloadDescriptor {
    /// Serialized media type (`application/json` or `text/plain`).
    pub content_type: TraceContentType,
    /// Total sanitized UTF-8 byte length committed so far.
    pub byte_length: u64,
    /// Bounded UTF-8 preview (at most 4096 bytes, cut on a scalar boundary).
    pub preview: String,
    /// True when `byte_length` exceeds `preview.len()`.
    pub truncated: bool,
    /// True once the span has finished and no further chunks will arrive.
    pub complete: bool,
}

/// OpenTelemetry event attached to a span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OtelSpanEvent {
    /// Event name.
    pub name: String,
    /// Timestamp in nanoseconds since the Unix epoch.
    pub time_unix_nano: u64,
    /// Optional structured event attributes (`gen_ai.*` / `soma.*`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, serde_json::Value>,
}

/// Folded OpenTelemetry-aligned span for a single step within a run attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunTraceSpan {
    pub step_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_step_id: Option<Uuid>,
    /// Deterministic 128-bit lowercase hex trace ID (32 chars).
    pub trace_id: String,
    /// Deterministic 64-bit lowercase hex span ID (16 chars).
    pub span_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    pub start_run_seq: u64,
    pub latest_run_seq: u64,
    pub kind: TraceStepKind,
    pub name: String,
    pub started_at_ms: u64,
    pub offset_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub start_time_unix_nano: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_time_unix_nano: Option<u64>,
    pub status: TraceStepStatus,
    pub otel_status: OtelSpanStatusCode,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<OtelSpanEvent>,
    pub input: SpanPayloadDescriptor,
    pub result: SpanPayloadDescriptor,
}

/// Authoritative derived summary metrics for a run attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunTraceSummary {
    /// Monotonic summary revision per attempt, independent of `run_seq`.
    pub summary_revision: u64,
    pub coverage: TraceCoverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otlp_export_coverage: Option<TraceCoverage>,
    pub status: TraceRunStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slowest_step_id: Option<Uuid>,
    pub step_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_changed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines_added: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines_removed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commands_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_out: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_cached: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_percent: Option<u8>,
    pub cost_status: CostStatusWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<String>,
}

/// Effective retention window, byte budget, and expiry status for a trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceRetentionInfo {
    pub retention_secs: u64,
    pub max_bytes: u64,
    pub retention_generation: u64,
    pub expired: bool,
}

/// Incremental mutation delivered on a `RunTrace` subscription stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunStepMutation {
    pub run_seq: u64,
    pub step_id: Uuid,
    pub op: TraceMutationOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<RunTraceSpan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_field: Option<TracePayloadField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_append: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<SpanPayloadDescriptor>,
}

/// Search match returned by `search_run_trace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceSearchHit {
    pub step_id: Uuid,
    pub start_run_seq: u64,
    pub kind: TraceStepKind,
    pub status: TraceStepStatus,
    pub field: TraceSearchField,
    pub byte_offset: u64,
    pub match_byte_len: u64,
    pub snippet: String,
    pub through_run_seq: u64,
}

/// Resolution result of `resolve_routing_receipt_trace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "resolution", rename_all = "snake_case")]
pub enum RoutingReceiptTraceResolution {
    /// Receipt revision is bound to a specific execution attempt.
    Bound {
        run_id: RunId,
        internal_thread_id: ThreadId,
    },
    /// Receipt revision produced no execution attempt (rule-only or pending project).
    NoRun {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        internal_thread_id: Option<ThreadId>,
    },
}
