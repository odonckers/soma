---
id: ADR-0014
title: Structured Run Observability and Waterfall Trace
status: accepted
date: 2026-12-31
supersedes: []
superseded_by: null
affects:
  - docs/architecture/observability.md
  - docs/design/soma-clients.md
  - .ael/system.k
  - scripts/check_docs.py
---

# ADR-0014: Structured Run Observability and Waterfall Trace

## Status

Accepted (2026-12-31). The Synapse extension is proposed for implementation.

## Context

A failed task may spend most of its time waiting for one command while several tools run concurrently. Flat output loses parentage, overlap and provider accounting. Parsing it in each client would also make search depend on scrollback and risk exposing secrets before policy checks. An external tracing service would add another copy of private work and another authorization boundary.

## Decision

Make the activity log the entry point for Glass-Box inspection. Soma Node owns one structured trace per run attempt. Harness adapters report spans, measured timing, usage and inspectable payloads modeled on the **OpenTelemetry Trace Data Model** (`trace_id`, `span_id`, `parent_span_id`, nanosecond timestamps, status, attributes and events) and **OTel GenAI Semantic Conventions** (`gen_ai.*`), reserving `soma.*` only for Soma-specific fields. The node redacts before any write, delivery or export and commits a replayable JSONL journal under XDG state. Existing line logs retain their own sequence.

Under ADR-0003, expose snapshot, live replay, full-run search, bounded payload reads and routing-receipt trace resolution through negotiated Synapse capability `run_observability`. Apply the same live delegation, Profile, Vault and room checks to every projection, including timing, routing receipts and search hits. Support **opt-in OTLP export** (OTLP/HTTP and OTLP/gRPC, off by default, configured in committable XDG TOML with secret headers in env/Keychain per ADR-0009/OOS-28) with per-Profile export opt-in and payload-content controls so Personal/private Vault content never leaks to a Work collector. Follow [SOMA-SPEC-OBSERVABILITY](../architecture/observability.md) for retention, OTLP mapping and disclosure.

Both [native clients](../design/soma-clients.md) present the same primary waterfall and inline step inspector. The compact auxiliary view links to it. Neither client invents costs or derives authoritative telemetry from console text.

## Consequences

### Positive

A viewer can jump from the slowest step to its input and result, search past evicted output and reproduce the same breakdown after reconnecting. A self-hosting operator can inspect the journal with ordinary JSON tools.

### Trade-offs & Negative

Adapters must identify duplicate observations and distinguish missing data from zero. The node pays for durable writes, scoped search and retention. Expiry limits historical diagnosis. Losing access to one protected source can close the trace to avoid revealing hidden work through gaps or totals.
