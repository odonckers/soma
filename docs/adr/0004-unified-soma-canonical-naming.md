---
id: ADR-0004
title: Unified Soma Canonical Naming and Legacy Retirement
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - README.md
  - DESIGN.md
  - docs/protocol/synapse.md
  - docs/design/soma-clients.md
  - .ael/system.k
---

# ADR-0004: Unified Soma Canonical Naming and Legacy Retirement

## Status

Accepted (2026-12-30).

## Context

Legacy projects used fragmented names (`botd`, `memd`, `engramd` as a standalone brand, `botlib`, `memlib`, `oxi`, `pulse`) and visual styles (Highlands/dither textures). Carrying mixed names and retired aesthetics into new specs and UI crates creates confusion for users, contributors, and coding agents.

## Decision

Standardize canonical user-facing and repository naming under the **Soma** brand:

- **soma** — monorepo and overall system.
- **Soma Node** (`soma` binary; internal crate `crates/somad`) — replaces `botd`.
- **Engram** (`engram` binary; internal crate `crates/engram`) — replaces `memd`.
- **synapse** — open wire protocol with `soma-client` and `engram-client` SDKs replacing `botlib` and `memlib`.
- **Soma Desktop** (`apps/desktop`, binary `soma-desktop`) — retires `oxi`.
- **Soma TUI** (`apps/tui`, binary `soma-tui`) — retires `pulse`.

Retire Highlands/dither styling in favor of native Apple-grade visual clarity defined in `DESIGN.md` and `docs/design/soma-clients.md`. Keep `.ael/system.k` entity `aliases` (`oxi`, `pulse`) where required to avoid breaking history checks.

## Consequences

### Positive

- Clear, consistent product vocabulary across binaries, documentation, design tokens, and `.ael/system.k`.
- Clean separation between user-facing names (`Soma Node`, `Engram`) and internal crate/wire identifiers (`somad`, `engramd`).

### Trade-offs & Negative

- Legacy reference docs under `docs/legacy/` intentionally retain historical names and must not be confused with current specifications.
