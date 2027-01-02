# Architecture Decision Records (ADRs)

Soma governs architecture documentation with a strict three-layer division of labor:

- **ADRs (`docs/adr/NNNN-slug.md`)** — Immutable **"Why"** records in Cognitect/Nygard format (`Context`, `Decision`, `Status`, `Consequences`) with machine-readable YAML frontmatter.
- **Living Specifications** — Authoritative **"What Is True Today"** OpenID/RFC-style specifications using RFC 2119 / RFC 8174 requirement keywords (`MUST`, `MUST NOT`, `SHOULD`, `MAY`):
  - [Synapse Wire Protocol Specification](../protocol/synapse.md) (`SOMA-SPEC-SYNAPSE`)
  - [Circles, Vaults & Federated Authorization Specification](../architecture/authorization.md) (`SOMA-SPEC-AUTHZ`)
  - [Onboarding, Memory Ownership & Authorized Bot Discovery Specification](../architecture/onboarding-discovery.md) (`SOMA-SPEC-ONBOARDING`)
  - [Soma Desktop & Soma TUI Design and Interaction Specification](../design/soma-clients.md) (`SOMA-SPEC-CLIENTS`)
  - [Shared Terminology & Glass-Box Lightweight Ontology Specification](../architecture/terminology.md) (`SOMA-SPEC-TERMINOLOGY`)
  - [Profiles, Spaces, Team-Folder Sidebar, and Bot-Configurable Layout Specification](../architecture/profiles-spaces.md) (`SOMA-SPEC-PROFILES-SPACES`)
  - [Pairing Mode & Multi-Human Agent Group Chat Specification](../architecture/group-chat-pairing.md) (`SOMA-SPEC-PAIRING-CHAT`)
  - [Structured Run Observability Specification](../architecture/observability.md) (`SOMA-SPEC-OBSERVABILITY`)
- **Executable Model (`.ael/system.k`)** — Structural boundaries, dependency bans, invariants, and code/test anchors enforced by `ael check`, citing `ADR-NNNN` IDs rather than duplicating rationale prose.

Use [TEMPLATE.md](TEMPLATE.md) when proposing a new ADR. Documentation integrity, bidirectional supersession, `affects:` ↔ `Governing ADRs` symmetry, and relative links/anchors are enforced in CI by `python3 scripts/check_docs.py`.

## Active ADRs

| ID | Title | Status | Date |
| --- | --- | --- | --- |
| [ADR-0001](0001-rust-monorepo-zero-blood.md) | Rust Monorepo and Zero Blood Language | `accepted` | 2026-12-30 |
| [ADR-0002](0002-ael-architecture-governance.md) | AEL Architecture Governance and CI Boundary Checks | `accepted` | 2026-12-30 |
| [ADR-0003](0003-synapse-open-wire-protocol.md) | Synapse Open Wire Protocol and Daemon Authority Split | `accepted` | 2026-12-30 |
| [ADR-0004](0004-unified-soma-canonical-naming.md) | Unified Soma Canonical Naming and Legacy Retirement | `accepted` | 2026-12-30 |
| [ADR-0005](0005-engram-dual-scope-documents-and-vaults.md) | Dual-Scope Documents and Vaults Under Engram | `accepted` | 2026-12-30 |
| [ADR-0006](0006-circles-vaults-obo-federated-authorization.md) | Circles, Vaults, and On-Behalf-Of Federated Authorization | `accepted` | 2026-12-30 |
| [ADR-0007](0007-apple-first-local-node-and-tailscale-networking.md) | Apple-First Local-Node Desktop Invariant and Tailscale Networking | `accepted` | 2026-12-30 |
| [ADR-0008](0008-cognitect-adrs-and-openid-living-specifications.md) | Cognitect ADRs and OpenID-Style Living Specifications | `accepted` | 2026-12-30 |
| [ADR-0009](0009-glass-box-xdg-and-zero-friction-ux.md) | Glass-Box XDG Configuration and Zero-Friction Progressive Disclosure | `accepted` | 2026-12-30 |
| [ADR-0010](0010-interoperable-task-backends.md) | Interoperable Common Tracker Protocol and Staged Adapter Architecture | `accepted` | 2026-12-30 |
| [ADR-0012](0012-profiles-spaces-and-bot-configurable-layout.md) | Arc/Ardia-Style Profiles, Spaces, Team-Folder Sidebar, and Bot-Configurable Layout | `accepted` | 2026-12-30 |
| [ADR-0013](0013-pairing-mode-multi-human-group-chat.md) | Pairing Mode and Multi-Human Agent Group Chat Over Synapse | `accepted` | 2026-12-30 |
| [ADR-0014](0014-structured-run-observability-and-waterfall-trace.md) | Structured Run Observability and Waterfall Trace | `accepted` | 2026-12-31 |
| [ADR-0015](0015-glass-box-lightweight-ontology-in-engram-vaults.md) | Glass-Box Lightweight Ontology in Engram Vaults | `accepted` | 2027-01-01 |

## Superseded / Deprecated ADRs

| ID | Title | Status | Superseded By | Date |
| --- | --- | --- | --- | --- |
| [ADR-0011](0011-shared-terminology-and-context-aware-glossaries.md) | Shared Terminology and Context-Aware Glossaries in Engram Vaults | `superseded` | `ADR-0015` | 2026-12-30 |

When an ADR is superseded, it moves into this section with its replacement (`superseded_by: ADR-XXXX`) and carries a top-of-body `> [!WARNING] SUPERSEDED by ADR-XXXX — Do not implement from this record.` banner so neither humans nor agents implement from stale context.
