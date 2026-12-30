---
id: ADR-0001
title: Rust Monorepo and Zero Blood Language
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - Cargo.toml
  - CONTRIBUTING.md
  - .ael/system.k
---

# ADR-0001: Rust Monorepo and Zero Blood Language

## Status

Accepted (2026-12-30).

## Context

The legacy predecessor ecosystem spanned eight separate repositories written across multiple languages, including Blood. Maintaining separate build graphs, wire type duplicates, and incompatible memory/orchestration toolchains slowed iteration and complicated cross-component safety verification.

## Decision

Consolidate Soma Node (`crates/somad`), Engram (`crates/engram`), the Synapse wire protocol (`crates/synapse`), client SDKs (`crates/soma-client`, `crates/engram-client`), the deferred Heme harness (`crates/heme`), Soma Desktop (`apps/desktop`, GPUI), and Soma TUI (`apps/tui`, Ratatui) into a single Rust Cargo workspace with zero Blood language code. Enforce `[workspace.lints.rust] unsafe_code = "forbid"` across all Rust workspace members.

## Consequences

### Positive

- One toolchain, lockfile (`Cargo.lock`), and CI verification graph covers daemons, wire protocol, SDKs, and native clients.
- Wire types and safety invariants are shared at compile time with `unsafe_code = "forbid"`.
- Eliminates Blood language maintenance and cross-repo schema drift.

### Trade-offs & Negative

- Non-Rust integrations (such as the TypeScript Raycast extension under `apps/raybot`) remain outside the Cargo workspace.
- macOS GPUI builds require a separate macOS CI runner job from Linux workspace checks.
