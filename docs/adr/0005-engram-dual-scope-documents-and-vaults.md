---
id: ADR-0005
title: Dual-Scope Documents and Vaults Under Engram
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - docs/protocol/synapse.md
  - docs/architecture/authorization.md
  - docs/architecture/onboarding-discovery.md
  - docs/architecture/terminology.md
  - docs/architecture/profiles-spaces.md
  - docs/architecture/group-chat-pairing.md
  - docs/design/soma-clients.md
  - .ael/system.k
---

# ADR-0005: Dual-Scope Documents and Vaults Under Engram

## Status

Accepted (2026-12-30).

## Context

Users and agents need both always-accessible personal or reference Markdown directories (such as `~/Notes` or household recipes) and workspace-scoped Multica-style documents isolated to a specific project/workspace. Storing documents inside `somad` would break the orchestration/memory authority split and prevent standalone `engram` operation.

## Decision

Assign ownership of all durable Markdown memory, recall, priming, and **dual-scope Documents / Vaults** exclusively to **Engram** (`crates/engram`):

1. **`mounted_dir` (always-accessible mounted directories)** — cross-workspace Markdown directories confined beneath their configured root via `O_NOFOLLOW`, honoring `read_only`.
2. **`workspace_docs` (workspace-specific documents)** — Multica-style hierarchical documents strictly isolated by `workspace_id` equality.
3. **`agent_mind` / `shared_mind`** — durable agent and shared memory vaults governed by the same Engram pre-retrieval admission model.

All document and Vault operations are exposed over Synapse with zero duplicate storage in `somad` or client apps.

## Consequences

### Positive

- One unified indexing, search, priming, and authorization engine governs both mounted directories and workspace docs.
- Workspace-specific documents cannot leak across workspaces while always-accessible mounts remain available everywhere authorized.

### Trade-offs & Negative

- `engram` must enforce both `workspace_id` equality and `O_NOFOLLOW` mount confinement in its storage layer.
- Clients must distinguish `mounted_dir` and `workspace_docs` scopes clearly in navigation and headers.
