---
id: ADR-0008
title: Cognitect ADRs and OpenID-Style Living Specifications
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - docs/adr/README.md
  - docs/adr/TEMPLATE.md
  - docs/protocol/synapse.md
  - docs/architecture/authorization.md
  - docs/architecture/onboarding-discovery.md
  - docs/architecture/terminology.md
  - docs/architecture/profiles-spaces.md
  - docs/architecture/group-chat-pairing.md
  - docs/design/soma-clients.md
  - .ael/system.k
  - scripts/check_docs.py
  - .github/workflows/ci.yml
---

# ADR-0008: Cognitect ADRs and OpenID-Style Living Specifications

## Status

Accepted (2026-12-30).

## Context

Mixing historical design rationale, current normative requirements, and executable structural rules inside the same Markdown documents causes stale guidance to linger and forces humans and coding agents to guess which statement reflects today's contract.

## Decision

Enforce a strict three-layer architecture documentation model:

1. **ADRs (`docs/adr/NNNN-slug.md`)** — Immutable **"Why"** records in Cognitect/Nygard format (`Status`, `Context`, `Decision`, `Consequences`) with machine-readable YAML frontmatter (`id`, `title`, `status`, `date`, `supersedes`, `superseded_by`, `affects`). Any `superseded` ADR MUST carry both `superseded_by: ADR-XXXX` and a top-of-body `[!WARNING]` banner (`SUPERSEDED by ADR-XXXX — Do not implement from this record.`).
2. **Living Specifications** (`docs/protocol/synapse.md`, `docs/architecture/authorization.md`, `docs/architecture/onboarding-discovery.md`, `docs/design/soma-clients.md`) — Authoritative **"What Is True Today"** documents with OpenID/RFC-style metadata headers, BCP 14 (`RFC 2119` / `RFC 8174`) requirements notation, stable numbered sections, `Security Considerations`, and `Conformance` / `Verification` matrices.
3. **Executable Model (`.ael/system.k`)** — Structural boundaries and invariants citing `ADR-NNNN` IDs rather than duplicating rationale prose.

Validate frontmatter schemas, sequential IDs, bidirectional supersession, `affects:` ↔ `Governing ADRs` symmetry, `docs/adr/README.md` Active/Superseded separation, `.ael/system.k` citations, and relative links/anchors in CI via `scripts/check_docs.py` (pure Python 3 stdlib).

## Consequences

### Positive

- Humans and agents can tell immediately what is active today versus why a past choice was made or replaced.
- CI fails closed on broken supersession links, stale warning banners, missing `affects:` paths, or broken Markdown anchors.
- Existing `§1`–`§N` anchors referenced by Rust code and schemas stay intact because RFC frontmatter precedes `## 1.`.

### Trade-offs & Negative

- Architectural changes that revise an accepted decision require adding a new ADR, superseding the old one bidirectionally, and updating affected living specs in the same PR.
