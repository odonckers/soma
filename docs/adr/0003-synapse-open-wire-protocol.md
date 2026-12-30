---
id: ADR-0003
title: Synapse Open Wire Protocol and Daemon Authority Split
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - docs/protocol/synapse.md
  - docs/architecture/onboarding-discovery.md
  - docs/architecture/terminology.md
  - docs/architecture/profiles-spaces.md
  - docs/architecture/group-chat-pairing.md
  - docs/design/soma-clients.md
  - .ael/system.k
---

# ADR-0003: Synapse Open Wire Protocol and Daemon Authority Split

## Status

Accepted (2026-12-30).

## Context

Coupling UI clients to daemon internals or storing client-only product state prevents third-party clients, multi-host federation, and independent bot automation. Combining live orchestration and durable Markdown memory inside one daemon contract also couples restart, indexing, and locking lifecycles unnecessarily.

## Decision

Publish **Synapse** (`crates/synapse`, `docs/protocol/synapse.md`) as the single open, versioned wire protocol with **zero client-only state**: every product capability (Profiles, Spaces, boards/workflows, issues, chat, pairing, federation, Vaults/docs, and memory) is exposed over Synapse. Strictly partition daemon authority between **`somad`** (`synapse_somad`, live orchestration) and **`engramd`** (`synapse_engram`, durable Markdown memory, recall, priming, and dual-scope Documents). `somad` communicates with `engramd` exclusively through `engram-client`, and clients communicate with `somad` through `soma-client` / Synapse. External harnesses plug in behind the uniform `external_harness` contract first, keeping `heme` decoupled.

## Consequences

### Positive

- Live orchestration and durable Markdown knowledge are independently replaceable and auditable.
- Any compliant client (Desktop, TUI, iOS, or authorized bot) can drive the full system over one published contract.
- Draft 2020-12 JSON Schemas and conformance tests keep documentation and wire behavior aligned.

### Trade-offs & Negative

- New product features require explicit Synapse frame and schema design before client implementation.
- `somad` acts as a stateless `EngramDocGateway` proxy for doc operations and must surface `engram_unavailable` when `engramd` is offline.
