# Structured Run Observability Specification

| Field | Value |
| --- | --- |
| **Spec ID** | `SOMA-SPEC-OBSERVABILITY` |
| **Version** | `1.0.0` |
| **Status** | Living Specification |
| **Governing ADRs** | [ADR-0014](../adr/0014-structured-run-observability-and-waterfall-trace.md) |
| **Normative References** | RFC 2119, RFC 8174, [AEL](../../.ael/system.k), [Synapse](../protocol/synapse.md), [authorization](authorization.md), [Profiles and Spaces](profiles-spaces.md), [GroupRoom](group-chat-pairing.md), [native clients](../design/soma-clients.md), [ADR-0009](../adr/0009-glass-box-xdg-and-zero-friction-ux.md) |

## Requirements Notation

Uppercase MUST, MUST NOT, SHOULD and MAY have their BCP 14 meanings under RFC 2119 and RFC 8174.

## 1. Scope and ownership

This is a **proposed** Synapse extension. Under ADR-0003, the executing Soma Node (`somad`) owns each run attempt, its activity journal and every derived value. Desktop, TUI and authorized automation MUST use the same operations via Synapse. Clients MUST NOT read journal files, query a harness directly or persist private trace indexes. Desktop uses its local node for federation.

Antigravity, Codex, Claude Code, OpenCode, Mistral Vibe and future Heme adapters MUST map native observations into the following contract at the harness boundary. When only console output exists, preserve the authorized scrubbed line stream and mark trace coverage `partial` or `unavailable`. Never infer tool calls, private reasoning, billing or precise intervals from text. A failed run can have a complete trace.

## 2. Span lifecycle

One trace covers one `run_id` (UUID). A retry MUST start a new run. Each journal mutation carries `schema_version: 1`, `run_id`, `step_id` (stable UUID within the attempt), `run_seq` (dense u64 starting at 1) and `op`. The node serializes commits and deduplicates adapter retries by stable source event identity before assigning a sequence. Native call IDs correlate chunks with their open span. Concurrent calls MUST NOT be paired by arrival order alone.

Spans map directly to the **OpenTelemetry Trace Data Model** and **OTel GenAI Semantic Conventions**:

- **Core OTel identity & timing:** `trace_id` (128-bit hex, deterministic per `run_id`), `span_id` (64-bit hex, deterministic per `step_id`), nullable `parent_span_id`, `start_time_unix_nano` / `end_time_unix_nano` (paired with monotonic `offset_ms` / `duration_ms` for skew-free waterfall math), `status` (`UNSET`/`OK`/`ERROR`), `attributes` and `events`.
- **OTel GenAI attributes:** `gen_ai.system`, `gen_ai.operation.name`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.cache_read.input_tokens`, `gen_ai.tool.name`, `gen_ai.tool.call.id`.
- **Soma-specific attributes (`soma.*` only):** `soma.profile_id`, `soma.bot_id`, `soma.run_id`, `soma.run_seq`, `soma.cost_status`, `soma.cost_usd`, `soma.coverage`.

| Operation | Required data and transition |
| --- | --- |
| `start` | Create once with nullable `parent_step_id` referencing an earlier start in this run, `kind`, scrubbed `name`, `started_at_ms` (Unix UTC), `offset_ms` (monotonic elapsed since run start), `status: running`, `duration_ms: null`. |
| `chunk` | Append to an open step's `field` (`input` or `result`) at its next scrubbed UTF-8 `byte_offset`. Include `data` and content type. Never overwrite a committed prefix. |
| `finish` | Seal once with `status` (`succeeded`, `failed`, `cancelled` or `interrupted`), monotonic `duration_ms`, final payload lengths and counters (§3). Preserve unknown duration as null on interruption. |

`kind` MUST be one of `model`, `tool` (including `exec_command`, `patch_apply`, MCP and Synapse tools), `reasoning` (explicitly published progress or reasoning summaries only), `subagent`, `approval` or `error`. An approval span conveys no decision authority. A separate child run requires its own authorized read. Uncorrelated or invalid transitions MUST mark coverage partial without attaching output to a guessed step.

The folded span retains its start sequence, latest mutation sequence and structured `input` and `result` descriptors. Each descriptor includes `content_type` (`application/json` or `text/plain`), `byte_length`, `preview`, `truncated` and `complete`. JSON preserves argument and result types. Previews and pages are inert text slices of the same sanitized serialization. Parse JSON only after complete assembly.

Example journal start, before any output arrives

```json
{"schema_version":1,"run_id":"77777777-7777-4777-8777-777777777777","step_id":"11111111-1111-4111-8111-111111111111","run_seq":1,"op":"start","parent_step_id":null,"kind":"tool","name":"exec_command","started_at_ms":1800000030000,"offset_ms":30000,"status":"running","duration_ms":null}
```

## 3. Authoritative summary

At each snapshot the node MUST return coverage, run status, `summary_revision` (monotonic u64 per attempt, independent of `run_seq`), elapsed `total_ms`, `model_ms`, `tools_ms`, `slowest_step_id`, step count and these counters. Filters affect the result list only.

- Total is elapsed wall duration measured with the run's monotonic clock through completion or the snapshot instant. Use half-open intervals clipped to that range. Union all tool intervals, then union model intervals excluding tool time. Concurrent tools count once. Unattributed time includes waits. Open intervals use the snapshot instant provisionally. Missing timing makes the affected split unavailable.
- Slowest is the longest completed timed step across all kinds, including failures. Break ties by earliest start sequence. Return null when none qualify. Count distinct starts, never chunks.
- `files_changed` counts distinct workspace-relative paths with observed edits. `lines_added` and `lines_removed` sum applied edit deltas. `commands_count` counts actual command launches. Deduplicate by operation identity and exclude parent rollups. Unknown counts are null.
- Sum authoritative, non-overlapping usage once per provider invocation. `tokens_in` includes `tokens_cached`, total tokens equal `tokens_in + tokens_out`. Display nearest whole percent of `100 × tokens_cached / tokens_in`. Missing operands, zero denominator or invalid subset yield unreported for the ratio.
- `cost_status: "reported"` requires `cost_usd` as an exact decimal string in millionths of USD, matching BotInspector `amount_micros` divided by 1,000,000. A reported zero is valid. Otherwise return `cost_status: "unreported"` and `cost_usd: null`. Use an authoritative attempt total when available, otherwise require complete reporting from every billable invocation. Never sum a provider total with its components or show a partial sum as the bill.

## 4. Synapse reads, search and replay

Negotiate `run_observability` on `ServiceKind::Somad` in Hello. Without it, requests MUST fail with `unsupported_capability`. Each operation carries `profile_id`, target host and client `selection_generation`, echoed on replies and events. Run-scoped operations also carry and echo `run_id`; `resolve_routing_receipt_trace` instead carries and echoes `receipt_id` and `routing_revision` (returning `run_id` only when a bound attempt exists). Apply §6 before reads and again before delivery.

| Proposed operation | Semantics |
| --- | --- |
| `get_run_trace(anchor_step_id?, cursor?)` | Return a consistent snapshot with summary (`summary_revision`), `through_run_seq`, folded spans ordered by start sequence and `next_cursor` (null at end). For a jump, center the first page on the requested step and include a backward cursor for earlier rows. |
| `RunTrace(after_run_seq, after_summary_revision?)` subscription | On attach/resume, ALWAYS emit an initial current summary frame ordered with live events so terminal transitions occurring after the last step mutation are never missed. Replay committed mutations strictly after `after_run_seq` and continue live without a race. Emit `run_step_updated` with the sequence, op and bounded changes. Send refreshed summary whenever `summary_revision` advances, including terminal run status even if no step finishes. Deduplicate steps by `run_seq` and summaries by `summary_revision` independently. |
| `get_run_step_payload(step_id, field, start_byte?, cursor?)` | **Expand / Show all** returns `byte_offset`, scrubbed text, next cursor and completeness at the snapshot. An initial search offset opens the page containing that byte. A growing field may end this page set while still open. Refresh for newer data. |
| `search_run_trace(query, kinds?, statuses?, cursor?)` | Match literal case-insensitive text across names, commands, input, results and published reasoning, including across chunk boundaries in all retained pages. Empty query lists filtered steps. AND filter groups, OR within each. Return ordered step IDs, field, original byte offsets and bounded snippets with next cursor. |
| `resolve_routing_receipt_trace(receipt_id, routing_revision)` | Resolve an inline `profiles_spaces` routing receipt to its specific bound routing attempt (`run_id`, `routing_revision`, `internal_thread_id`) or return explicit `no_run` when triage produced no run. Require fresh receipt, thread, project and trace authorization. Reject a mismatched/rerouted receipt with `revision_conflict` instead of returning the thread's latest attempt. |

The node MUST cap each live field preview at 4096 UTF-8 bytes cumulatively per step. Subsequent chunks still advance the sequence and length with no excess text. Set `truncated` whenever bytes are omitted. Payload pages MUST be at most 65536 bytes, cut at scalar boundaries. List and search pages MUST contain at most 100 entries. Reduce pages further to fit the negotiated serialized frame limit including escaping and envelope. Never silently lose bytes or return a non-advancing cursor. Fail explicitly if even one item cannot fit.

Search hits and jump requests MUST carry the snapshot watermark so a stale hit cannot select different content. Opaque cursors MUST bind the authenticated scope, run, method, parameters, snapshot watermark and retention generation. A cursor is never authority. After authorization, reject stale snapshots with `revision_conflict` and restart. Buffer later updates during paging or resnapshot on overflow. Keep trace `run_seq` independent of both dense `run_log` numbering and sparse envelope `sequence`. Drop duplicates through the applied watermark even after eviction. On a gap, suspend application, show the missing range and resume from the last contiguous mutation. If replay is unavailable, replace from a fresh snapshot. Follow Synapse identity and incarnation resets.

## 5. Glass-Box storage, recovery and opt-in OTLP export

After §6 sanitization, append one versioned JSON object per line to `$XDG_STATE_HOME/soma/runs/<run_id>.jsonl` (default `~/.local/state/soma/runs/`). Use node-generated IDs, owner-only directories/files (0700/0600 or equivalent) and reject symlink traversal. Never write trace data to committable config or Engram memory. The JSONL file is the write-ahead log (WAL). Include source deduplication and authorization provenance with records, plus run start/end metadata outside step numbering. Commit durably before publishing.

On recovery discard an incomplete final line, validate contiguous mutations and rebuild indexes from sanitized data. Quarantine interior corruption. Seal abandoned open steps as interrupted with unknown timing where necessary. A write failure MUST surface incomplete coverage and MUST NOT cause a raw-output fallback.

The node MUST expose its effective finite retention window and byte budget with the snapshot. Operator policy controls both. At startup, periodically and under budget pressure, expire completed attempts past the window, then evict oldest completed attempts first until within budget. Enforce expiry at read time. Remove pages, indexes and stale snapshots together. Compaction MUST atomically replace derived data without renumbering or losing retained chunks. Never evict a live attempt to make space. If capacity is exhausted, stop capture and signal partial coverage. An authorized viewer of a known expired attempt sees `Trace expired` via run metadata.

**Opt-in OTLP export.** Soma Node MAY export traces to an external collector (Datadog, Grafana Tempo, Honeycomb, Jaeger or any OTel collector) over **OTLP/HTTP** or **OTLP/gRPC**. Export is **off by default** and configured in committable XDG TOML (`~/.config/soma/...`) with secret auth headers resolved strictly from environment variables or OS Keychain (never stored inline in TOML per ADR-0009 and OOS-28). Every exported span uses the §2 OTel Trace Data Model and GenAI attributes and passes through §6 redaction **before** export. Spans with an unknown `end_time_unix_nano` (such as recovered interrupted steps with `duration_ms: null`) MUST remain in the local JSONL journal and waterfall, MUST NOT be exported with an omitted, zero or fabricated restart end timestamp, and MUST instead be skipped from OTLP export with explicit `partial` export coverage. Export requires **per-Profile opt-in** with an explicit payload-content toggle (`metadata_only` for timing/status/usage/model/tool names vs. `redacted_payloads` for scrubbed inputs/outputs/reasoning) so Personal or private Vault content MUST NOT leak to a Work exporter. Exporter failures MUST NOT block local run execution or WAL persistence.

## 6. Security Considerations

1. **Before persistence or emission**, scrub nested arguments, results, names, paths, summaries, errors and console output. OOS-28 permits sorted `env_keys` names only where authorized. Strip environment values, known secret substitutions, bearer credentials and private key blocks. Buffer ambiguous prefixes across chunks, replace protected content with a fixed marker and withhold fields that cannot be safely classified. Never log raw buffers, queries or secret-derived lengths. Index only sanitized content. Render controls inert.
2. **Before retrieval**, require current run and source access under ADR-0006. Intersect authenticated actor ∩ delegator for OBO with peer grants, active Profile, `ProfileVaultCeiling` and source Vault policy. Require current Engram authorization for Vault-derived content. Preserve original audience and history limits. Under ADR-0013 enforce `GroupRoom` membership and `from_join` boundaries with the full current viewer set including offline members and live observers. Empty, unknown or stale authority fails closed.
3. Authorize the entire trace including all dependencies before search, aggregation, replay, copy fetch or expansion. If any step is inaccessible deny the trace uniformly as `not_found` like an unknown ID. Expose no names, timing bars, hidden counts, gaps, snippets or cursors. Recheck newly introduced sources before releasing updates. A `profiles_spaces` routing receipt resolves its exact `SessionKind::InternalRoutingThread` attempt only via `resolve_routing_receipt_trace(receipt_id, routing_revision)`: check fresh receipt, thread and project access first, then check trace access only when a bound attempt exists. Never enumerate hidden threads, fall back to a shared thread's latest run or treat the chip as a grant.
4. **VisibilityRevoked** (`ResyncFrame { reason: "visibility_revoked" }`) MUST fence subscriptions, queued sends, pages and searches immediately. Invalidate server cursors and scoped caches. Clients MUST increment `client_fence_epoch`, cancel outstanding work and purge rows, receipts, counters, queries, previews and copy buffers before repaint. Reject delayed replies by captured epoch, selection generation and attempt even after switching away and back. Apply the same purge on Profile or identity change. Reopen only with fresh authorization.

## 7. Conformance matrix

| ID | Required implementation evidence |
| --- | --- |
| OBS-01 | Replay fixtures for each adapter through a temporary XDG node and real Synapse client. Duplicate a chunk, interrupt a write and restart. Compare recovered spans with the live fold. Verify unsupported capability and partial console-only coverage. |
| OBS-02 | For 110 s total, model [0,60) and tools [50,100), [70,110) give Model 50 s and Tools 60 s. The model wins Slowest at 60 s. Verify ties, missing usage, reported zero and 970 cached of 1000 input with 200 output yielding 97% and 1200 tokens. |
| OBS-03 | Search a multibyte result beyond 64 KiB across chunk boundaries. Reassemble Show all byte-for-byte, drop a live mutation, repair the gap and retry under a new run ID. Expire the original during paging. Snapshot a running attempt after its last step finishes, transition the run to failed with zero new step mutations before calling `RunTrace(after_run_seq, after_summary_revision?)`, and verify the initial summary frame immediately delivers the terminal status. |
| OBS-04 | Split synthetic bearer and key fixtures between chunks. Inspect WAL, indexes, diagnostics, line logs, wire frames and opt-in OTLP exports (both `metadata_only` and `redacted_payloads` modes, verifying Personal Profile isolation from a Work exporter) for leaks. Recover a step that crashed after `start` (null duration) and verify it stays locally as `interrupted`, is skipped by OTLP export without a zero/restart end time, and marks export coverage `partial`. Revoke delegation, Vault, Profile, project and room visibility independently during search and receipt expansion. From a fresh client with no `run_id`, test two routing receipts sharing one `internal_thread_id` (older chip resolves only its bound attempt or `no_run`) and a reroute mid-lookup (returns `revision_conflict`). Deliver delayed responses and verify zero stale output or metadata. |
| OBS-05 | Run the [client verification matrix](../design/soma-clients.md#10-phase-3-walkthrough-and-verification-matrix) on GPUI and Ratatui with the same trace and compare selected IDs, timestamps, counters, focus and sanitized payloads. |
