# Soma

Soma is an open-source, self-hostable multi-agent operating system built in Rust. It consolidates **Soma Node** (`soma`, internal crate `crates/somad`), **Engram** (`engram`, internal crate `crates/engram`), the open wire protocol (`synapse`), client SDKs, and native clients into a single Cargo workspace.

By default, **Soma Node** (`soma`) embeds and manages **Engram** (`engram`) for one-command personal or family setup (planned CLI: `soma up` / `soma serve`). Engram can also be run as a standalone server (planned CLI: `engram serve`) and reached via `engram-client`.

## Workspace Layout

### Rust Workspace Members

| Crate / App | Path | Kind | Purpose |
| --- | --- | --- | --- |
| `synapse` | `crates/synapse` | lib | Open wire protocol types and contracts |
| `somad` | `crates/somad` | lib / bin (`soma`) | Soma Node orchestration host (embeds/manages `engram` by default) |
| `engram` | `crates/engram` | lib / bin (`engram`) | Engram Markdown memory, recall, priming, and workspace docs service (embedded or standalone) |
| `soma-client` | `crates/soma-client` | lib | Rust SDK client for `soma` (Soma Node) |
| `engram-client` | `crates/engram-client` | lib | Rust SDK client for `engram` (Engram) |
| `heme` | `crates/heme` | lib | Deferred standalone supervised agent loop harness |
| `soma-desktop` | `apps/desktop` | bin (`soma-desktop`) | Native GPUI desktop client |
| `soma-tui` | `apps/tui` | bin (`soma-tui`) | Keyboard-first Ratatui terminal client |

### Non-Cargo Directories

| Path | Purpose |
| --- | --- |
| `apps/raybot` | TypeScript Raycast extension (outside Cargo workspace members) |
| `docs/adr` | Cognitect/Nygard Architecture Decision Records (`ADR-NNNN`) and supersession index |
| `docs/architecture` | System architecture, security, and authorization specifications |
| `docs/design` | Design and interaction specifications |
| `docs/legacy` | Reference specs, wire schemas, and architecture docs audited from the 8 legacy repositories |

## Architecture Specifications

- [Architecture Decision Records (ADRs)](docs/adr/README.md) — immutable Cognitect/Nygard decision records (`ADR-0001`–`ADR-0015`, with `ADR-0011` superseded by `ADR-0015`) governing the living specs and `.ael/system.k`.
- [Circles, Vaults & Federated Authorization Specification](docs/architecture/authorization.md) — unified Principal/Circle/Vault model, TOML schemas (Personal, Family, Organization), On-Behalf-Of (`actor ∩ delegator`) scope evaluation, write-back tainting, cross-stack peer grants, and `.ael/` security invariants.
- [Onboarding, Memory Ownership & Authorized Bot Discovery Specification](docs/architecture/onboarding-discovery.md) — zero-friction personal startup, two-step ALPN invite acceptance, authorized bot/team/Space discovery, and Engram Vault ownership over Synapse.
- [Shared Terminology & Glass-Box Lightweight Ontology Specification](docs/architecture/terminology.md) — backward-compatible `kind = "terminology"` Vault collection inside Engram with optional ontology taxonomy/relations/properties, bilateral pre-traversal OBO admission, `ENGRIDX1` v3 graph cache, bounded 1-hop auto-priming, Synapse RPCs, and poisoning defenses.
- [Profiles, Spaces, Team-Folder Sidebar, and Bot-Configurable Layout Specification](docs/architecture/profiles-spaces.md) — Arc/Ardia-inspired Profile → Space → Team Folder / Standalone Bot hierarchy, monotonic Profile Vault narrowing, `OOS-28` provider resolution, proposed Synapse `"profiles_spaces"` contract, and Desktop/TUI sidebar layouts.
- [Pairing Mode & Multi-Human Agent Group Chat Specification](docs/architecture/group-chat-pairing.md) — `SessionKind::GroupRoom` over Synapse (`"group_chat_pairing"`), full-roster multi-human OBO intersection, four-channel mid-session narrowing isolation, ephemeral presence, and roster-bound approvals.

## Design Specifications

- [Soma Design System](DESIGN.md) — canonical brand identity, all-size logo system (`assets/brand/`), visual language summary, WCAG 2.1 contrast floors, and cross-client architecture.
- [Synapse Open Wire Protocol Specification](docs/protocol/synapse.md) — versioned wire protocol, framing, replay, visibility, and dual-scope document/memory contracts for `somad` and `engramd`.
- [Soma Desktop & Soma TUI Design and Interaction Specification](docs/design/soma-clients.md) — canonical Phase 3 visual, layout, keyboard, and verification contract for Soma Desktop (GPUI) and Soma TUI (Ratatui).

## Quickstart

Requires the Rust toolchain pinned in [`rust-toolchain.toml`](./rust-toolchain.toml) (`1.99.1`).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace
cargo test --workspace
cargo run -p somad --bin soma
cargo run -p engram --bin engram
```

## Contributing & Governance

- [CONTRIBUTING.md](./CONTRIBUTING.md) — local setup, verification, and commit conventions
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — community expectations
- [SECURITY.md](./SECURITY.md) — private vulnerability reporting
- [docs/legacy/README.md](./docs/legacy/README.md) — legacy repository audit and migration index

## License

MIT — see [LICENSE](./LICENSE).
