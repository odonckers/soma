---
id: ADR-0015
title: Glass-Box Lightweight Ontology in Engram Vaults
status: accepted # proposed | accepted | deprecated | superseded
date: 2027-01-01
supersedes:
  - ADR-0011
superseded_by: null
affects:
  - docs/architecture/terminology.md
  - docs/architecture/group-chat-pairing.md
  - docs/architecture/authorization.md
  - docs/protocol/synapse.md
  - docs/design/soma-clients.md
  - .ael/system.k
---

# ADR-0015: Glass-Box Lightweight Ontology in Engram Vaults

## Status

Accepted (2027-01-01). Supersedes [ADR-0011](0011-shared-terminology-and-context-aware-glossaries.md).

## Context

[ADR-0011](0011-shared-terminology-and-context-aware-glossaries.md) established **Shared Terminology & Context-Aware Glossaries** as a typed Vault collection (`kind = "terminology"`) owned by **Engram** (`engram` / `engramd`), shipped in v1 (`OOS-36`, `3046e83`) with `"engram_terminology"` / `"engram_terminology_gateway"` Synapse capabilities, flat frontmatter (`term`, `aliases`, `definition`, `examples`, untyped `see_also`), pre-resolution `admit_record`, and bounded `<terminology>` auto-priming.

However, flat dictionary entries only solve acronyms and isolated definitions. Agents and humans operating across personal, family, and company contexts also need structured domain relationships—taxonomies (`is_a` / `part_of`), semantic disambiguation (`disjoint_with`), typed operational edges (`owns`, `governed_by`, `escalates_to`, `replaces`, plus custom predicates), and bounded scalar facets (`properties`)—without the authoring burden of OWL/RDF/SPARQL or the operational cost of a separate graph database.

In addition, extending terminology into a graph introduces five concrete systems and security hazards proven in the live Rust implementation:

1. **`Eq` and safe-integer fidelity on `properties`:** `TermRecord` and Synapse frame enums derive `PartialEq, Eq, Serialize, Deserialize, JsonSchema`. Unbounded `f64` floats or arbitrary `i64` values outside `±(2^53 - 1)` would break `Eq`, canonical payload hashing, or Synapse JSON integer fidelity.
2. **Cross-Vault `max_classification`, reverse-edge leaks, and shadowed graph pollution:** An edge `(u --[p]--> v)` can cross Vaults (`vault(u) != vault(v)`). Checking `v` against `vault(u).max_classification`, indexing reverse edges globally before OBO admission, or keeping shadowed records active in the effective graph would leak unadmitted concepts, create dangling-target existence oracles, or conflate overrides.
3. **1-hop turn taint attenuation gap:** Priming a neighbor `v` alongside seed `u` without folding `v`'s `audience` and `integrity_tier` (and auditing `v.id`) would inject restricted context into a prompt without narrowing write-back `conf_audience`.
4. **Attestation substitution and secret-scanner bypass:** Omitting new ontology fields (`concept_kind`, `broader`, `relations`, `properties`) from `terminology_upsert_payload_sha256`, `CommandLedger::hash_params`, or `evaluate_terminology_write_gate` text scanning would permit swapping malicious edges under a benign approval attestation or leaking secrets in edge notes/properties.
5. **Candidate review blindness:** Because `lookup_term` and `get_concept_neighborhood` exclude `status == candidate`, `TermSummary::full_for_review` MUST carry all ontology fields so human approvers inspect every proposed edge and property before promoting a `T4` candidate.

Four alternatives were considered and rejected:

1. **OWL / RDF / JSON-LD / SPARQL:** Introduces steep authoring friction, blank-node canonicalization hazards for `payload_sha256` approvals, and query complexity incompatible with human-editable XDG Markdown + TOML ([ADR-0009](0009-glass-box-xdg-and-zero-friction-ux.md)) and the `150ms` priming budget.
2. **External or embedded graph DB (Neo4j, SQLite/RocksDB graph store):** Creates a second mutable source of truth alongside `.md` files (`INV-TERM-06`). A disposable forward/reverse adjacency index inside `$XDG_CACHE_HOME` `ENGRIDX1` v3 is 100% rebuildable.
3. **Separate `kind = "ontology"` Vault collection:** Splits definitions from their taxonomic and relational context and forces migrating existing `kind = "terminology"` files.
4. **Post-traversal OBO filtering:** Traversing across unadmitted Vaults before filtering leaks node existence via degree truncation, cycle diagnostics, and timing/cursor offsets (`INV-TERM-07`).

## Decision

We supersede [ADR-0011](0011-shared-terminology-and-context-aware-glossaries.md) and evolve `SOMA-SPEC-TERMINOLOGY` (`docs/architecture/terminology.md`) to **`2.0.0` — Glass-Box Lightweight Ontology** inside existing `kind = "terminology"` Engram Vault collections, preserving 100% backward compatibility with v1 flat terminology Markdown files.

Specifically:

1. **Retain v1 foundations:** `engramd` continues to exclusively own storage, indexing, admission, and resolution (`INV-TERM-01`..`INV-TERM-06`), with existing flat `kind = "terminology"` files 100% valid under safe defaults. Implemented v1 capabilities (`"engram_terminology"` / `"engram_terminology_gateway"`) remain intact and backward-compatible.
2. **Additive `+++` TOML ontology frontmatter:** Keep `#[serde(deny_unknown_fields)]` on `TermFrontMatter` and add four optional fields:
   - `concept_kind`: `ConceptKind` snake_case enum (`concept` | `acronym` | `entity` | `role` | `system` | `process` | `policy`; default `concept`), orthogonal to `acronym: bool` (with coherence check forbidding `concept_kind = "acronym"` + `acronym = false`).
   - `broader`: optional taxonomy parent shorthand (`0..=16` items, projected as `is_a` unless overridden by explicit `is_a`/`part_of`).
   - `relations`: typed directed edges (`0..=64` `{ predicate, target, note? }`) supporting 8 canonical predicates (`is_a`, `part_of`, `owns`, `governed_by`, `escalates_to`, `replaces`, `disjoint_with`, `see_also`) plus extensible snake_case custom predicates, bridging flat `see_also` losslessly.
   - `properties`: bounded `BTreeMap<String, ConceptPropertyValue>` (`0..=32` entries) restricting scalars to `bool`, IEEE-754 safe integer `i64` in `-(2^53 - 1)..=(2^53 - 1)`, or non-control `String` (`1..=256` chars) — preserving `Eq`, deterministic hashing, and JSON safe-integer fidelity.
3. **Bilateral pre-traversal OBO admission & cycle safety (`INV-TERM-07`, `INV-TERM-08`):**
   - `engramd` computes admitted active records $V_{\text{adm}}$ (checking each endpoint against **its own owning Vault's** `max_classification` and live recursive `source_refs`), then retains precedence winners $V_{\text{eff}} \subseteq V_{\text{adm}}$.
   - An edge $(u \xrightarrow{p} t)$ is admitted into the effective ontology graph $G_{\text{eff}}$ (`admit_ontology_edge`) **iff** both $u \in V_{\text{eff}}$ and resolved target $v \in V_{\text{eff}}$ ($v \neq u$). Unresolved/unadmitted/`candidate`/shadowed targets are silently omitted with zero dangling targets, zero existence oracles, and reverse edges built solely from admitted edges.
   - Intra-Vault taxonomy cycles (`broader`, `is_a`, `part_of`) are rejected on `upsert_term`; runtime traversal uses visited sets, hard bounds, and deterministic cycle-head diagnostics (`OntologyDiagnostic::TaxonomyCycle`).
4. **Disposable `ENGRIDX1` v3 graph cache & bounded 1-hop auto-priming:**
   - Bump `INDEX_SCHEMA_VERSION` from `2` to `3` (retaining `INDEX_MAGIC = b"ENGRIDX1"`) with per-Vault forward/reverse adjacency inside `$XDG_CACHE_HOME`.
   - Extend early-turn `<terminology>` auto-priming with up to `MAX_PRIMED_RELATIONS_PER_TERM = 6` admitted 1-hop edges (unambiguous rank `0..=8`) and `MAX_PRIMED_PROPS_PER_TERM = 4` scalar properties inside `PrimeBudget.terminology` and the `150ms` deadline, preserving byte-identical v1 single-line XML whenever ontology enrichment is not opted in or a record has no explicit v2 ontology metadata (so flat v1 `see_also` bridging never alters v1 `context_hash`), and folding every primed neighbor's `audience` and `integrity_tier` into turn taint attenuation and `PrimingAuditEntry`.
5. **Negotiated Synapse v2 ontology RPCs & zero-client-state UX:**
   - Proposed capabilities `"engram_ontology"` (requires `"engram_terminology"`) and `"engram_ontology_gateway"` (requires `"engram_terminology_gateway"`) expose `get_concept_neighborhood`, `query_ontology_relations`, and `project_ontology_slice` (returning `ProjectedConceptNode` without raw stored link fields), plus `#[serde(default)]` extensions on `TermRecord`, `TermSummary`, and `upsert_term` (bound into `payload_sha256`, `CommandLedger::hash_params`, secret scanning, and `full_for_review`; unnegotiated v1 callers MUST fail closed with `ErrorCode::UnsupportedCapability` when attempting to promote candidates carrying non-default v2 ontology data).
   - Clients surface **Glossary List**, **Taxonomy Tree**, and **Concept Neighborhood Companion** views inside **Docs / Vaults → Terminology**, gracefully degrading to flat v1 when absent and purging all cached state on `VisibilityRevoked`.
6. **Immutability & supersession record:** This ADR supersedes `ADR-0011` per [ADR-0008](0008-cognitect-adrs-and-openid-living-specifications.md) because `ADR-0011` froze v1 as flat frontmatter and still described v1 RPCs as unshipped proposals.

## Consequences

### Positive

- **Zero-migration ontology evolution:** Existing flat `kind = "terminology"` Markdown files remain 100% valid with identical v1 golden `context_hash` output.
- **No external graph DB:** Forward/reverse adjacency lives strictly inside the rebuildable `$XDG_CACHE_HOME` `ENGRIDX1` v3 cache.
- **Formally airtight OBO isolation:** Bilateral `admit_ontology_edge` over $V_{\text{eff}}$ structurally eliminates dangling-target existence oracles, reverse-edge leaks, and shadowed graph pollution, and 1-hop taint folding closes the neighbor write-back widening gap.
- **Safe approval and review workflows:** Binding all ontology fields into `payload_sha256`, secret scanning, and `full_for_review` preserves `INV-TERM-05` guarantees across graph mutations.

### Trade-offs & Negative

- **Cache schema bump:** Upgrading from `ENGRIDX1` v2 to v3 triggers a one-time transparent rebuild per Vault from on-disk Markdown.
- **Bounded 1-hop expressiveness:** By design, there is no multi-hop inference engine, SPARQL query language, or OWL reasoner; callers needing broader context use explicit `depth ∈ {1, 2}` `get_concept_neighborhood` or `project_ontology_slice` RPCs.
- **Spec-first staging for v2:** `"engram_ontology"` and `"engram_ontology_gateway"` are proposed v2 extensions in [terminology.md](../architecture/terminology.md) and MUST fail closed with `ErrorCode::UnsupportedCapability` until implemented across `crates/synapse`, `crates/engram`, `crates/somad`, and clients.
