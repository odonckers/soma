---
id: ADR-0002
title: AEL Architecture Governance and CI Boundary Checks
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - .ael/system.k
  - scripts/check_boundaries.py
  - .github/workflows/ci.yml
---

# ADR-0002: AEL Architecture Governance and CI Boundary Checks

## Status

Accepted (2026-12-30).

## Context

In a multi-crate Rust workspace, informal layering agreements erode quickly through accidental `Cargo.toml` path dependencies, aliased imports, or daemon internals leaking into client crates. Documentation alone does not fail CI when a boundary is crossed.

## Decision

Govern structural component boundaries, dependency prohibitions, security invariants, and implementation anchors using **AEL (`0xff-ai/ael`)** under `.ael/system.k` and `.ael/ael.lock`, verified in CI with `ael check --yes --strict` and `ael diff --fail-on-breaking`. Complement AEL with `scripts/check_boundaries.py` to enforce the exact `cargo metadata` crate dependency allowlist in CI.

## Consequences

### Positive

- Crate boundary violations and missing invariant verification anchors fail CI deterministically.
- `.ael/ael.lock` detects unreviewed structural drift across pull requests.
- Rationale stays in ADRs while `.ael/system.k` stays focused on executable rules and references.

### Trade-offs & Negative

- Contributors modifying crate edges or bound symbol names must update `.ael/system.k` and run `ael lock`.
- CI installs the pinned `@0xff-ai/ael@0.2.0` CLI in its dedicated architecture check job.
