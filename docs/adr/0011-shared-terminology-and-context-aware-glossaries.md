---
id: ADR-0011
title: Shared Terminology and Context-Aware Glossaries in Engram Vaults
status: superseded # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: ADR-0015
affects:
  - docs/architecture/terminology.md
  - docs/architecture/group-chat-pairing.md
  - docs/architecture/authorization.md
  - docs/protocol/synapse.md
  - docs/design/soma-clients.md
  - .ael/system.k
  - scripts/check_docs.py
---

# ADR-0011: Shared Terminology and Context-Aware Glossaries in Engram Vaults

> [!WARNING]
> SUPERSEDED by ADR-0015 — Do not implement from this record.

## Status

Accepted (2026-12-30).

## Context

Users, families, and engineering teams rely on domain-specific vocabulary, acronyms, and internal codenames whose meanings depend on context—for example, `"group"` or `"P0"` can mean different things in a Work Workspace, an Organization Circle, a Family Vault, or Personal notes. Without a shared, scope-aware glossary, humans and agents repeatedly misinterpret terms or leak internal codenames across personal, family, and contractor sessions.

Three alternatives were considered and rejected:

1. **Storing glossaries in `somad` or in clients:** Breaks the single-owner authority split ([ADR-0003](0003-synapse-open-wire-protocol.md), [ADR-0005](0005-engram-dual-scope-documents-and-vaults.md)), prevents standalone `engram` operation, and introduces client-only state or cross-daemon synchronization drift.
2. **Creating a dedicated terminology daemon or database:** Adds operational overhead and opaque storage incompatible with Soma's glass-box XDG Markdown/TOML model ([ADR-0009](0009-glass-box-xdg-and-zero-friction-ux.md)).
3. **Proliferating a new top-level `VaultKind` (`terminology`):** Conflates content type with filesystem confinement. Existing `VaultKind` values (`mounted_dir`, `workspace_docs`, `agent_mind`, `shared_mind`) govern OS-level confinement (`O_NOFOLLOW`, `verify_exact_dir_entry`, `nlink == 1`, and `workspace_id` isolation).

Additionally, because glossary definitions are automatically injected into early-turn LLM prompts, an unguarded external write path would create a persistent prompt-injection and glossary-poisoning vector equivalent to poisoning a `skill` or `trait`.

## Decision

We adopt **Shared Terminology & Context-Aware Glossaries** as a **typed collection (`kind = "terminology"`)** inside existing **Engram** (`engram` / `engramd`) Vaults, exposed uniformly over **Synapse** (`synapse::engram` and a stateless `somad` gateway), and surfaced at the top of **Docs / Vaults** in Soma clients.

Specifically:

1. **Owned by `engram`, glass-box on disk:** Terminology entries are human-editable Markdown files with `+++` TOML frontmatter (`kind = "terminology"`, `term`, `aliases`, `definition`, `examples`, `see_also`) stored inside any eligible Vault (`mounted_dir`, `workspace_docs`, or `shared_mind` / personal Vaults) under pure XDG paths ([ADR-0009](0009-glass-box-xdg-and-zero-friction-ux.md)). `agent_mind` scratch notes are excluded from shared glossary resolution.
2. **Pre-resolution OBO admission & deterministic precedence:** `engramd` does not replicate `[circles]` membership tables ([ADR-0006](0006-circles-vaults-obo-federated-authorization.md)). Every lookup, listing, upsert, and priming call MUST arrive inside `ScopedRequest` carrying `somad`'s Ed25519-signed `ScopeAssertion` (unscoped `Request` frames fail closed with `ErrorCode::Forbidden`). `engramd` executes `intersect_vault_scope` + 4-stage `admit_record` **strictly before** precedence ranking (or the review-only `admit_candidate_for_review` predicate solely when an authorized `Person` explicitly requests `include_candidates: true`). Admitted matches resolve deterministically from narrowest to broadest using each Vault's `glossary_tier`: **Workspace → Circle/Org → Family → Personal**, returning explicit source Vault provenance and admitted-only shadowed summaries.
3. **Dual consumption (bounded auto-priming + active RPCs):**
   - *Passive auto-priming:* `engramd`'s disposable `ENGRIDX1` cache builds a normalized `term` / `aliases` lookup table and injects an inert XML-escaped `<terminology>` block under a dedicated `PrimeBudget.terminology` budget during early-turn `Prime` (with exact-case matching for short stopword-colliding acronyms).
   - *Active Synapse RPCs:* Proposed `engram_terminology` (on `ServiceKind::Engramd`) and `engram_terminology_gateway` (on `ServiceKind::Somad`) capabilities expose `lookup_term`, `list_terminology`, and `upsert_term` to both `Person` principals (via `somad` gateway) and `Bot` actors (within OBO `ScopeAssertion`).
4. **Poisoning defense on `upsert_term`:** Glossary writes enforce secret-material refusal, `read_only` checks, `PeerTainted` refusal on bot turns, and payload-bound human `ApprovalAttestation` whenever `integrity_tier < T2Agent` (including `T4UntrustedExternal`, even in `mode = "personal"`), when widening beyond `conf_audience`, or when Vault write policy requires approval.
5. **Client surface (`Docs / Vaults` today, `Artifacts`-ready long term):** Soma Desktop, Soma TUI, and upcoming iOS surface a pinned **Terminology** collection at the top of **Docs / Vaults** with tier/Vault filter pills, provenance badges, shadowed-override disclosure, optimistic `--base-revision` editing, and immediate purge on `VisibilityRevoked`. Modeling it as a typed Vault collection (`CollectionDescriptor { kind: "terminology" | ... }`) keeps the path open for future typed `Vaults` / `Artifacts`.

## Consequences

### Positive

- **Zero duplication & glass-box transparency:** Users can inspect, edit, diff, and Git-manage glossaries directly in Markdown + TOML without touching a separate database or daemon.
- **No cross-scope leakage or existence oracles:** Pre-resolution `admit_record` ensures confidential Work codenames never leak into or shadow Family, Personal, or contractor sessions.
- **Prompt-injection hardening:** Treating glossary entries like `skill`/`trait` for write approval prevents `T4UntrustedExternal` text from silently poisoning every viewer's early-turn prompt context.
- **Seamless client ergonomics:** Clients remain thin Synapse consumers with zero `engram-client` dependencies and no client-only glossary state.

### Trade-offs & Negative

- **New index structures & cache rebuilds:** Extending `ENGRIDX1` with normalized term/alias tables increases cache schema versioning and requires transparent rebuild on stale magic/version headers.
- **Approval friction for external-origin terms:** Bots operating on `T4UntrustedExternal` input cannot directly publish terminology without human sign-off (or quarantine review on managed Vaults).
- **Spec-first staging:** Wire methods are defined as proposed Synapse v0.1+ negotiated extensions (`engram_terminology` / `engram_terminology_gateway`) in [terminology.md](../architecture/terminology.md) and must fail closed with `UnsupportedCapability` until implemented in `crates/synapse`, `crates/engram`, and `crates/somad`.
