# Soma

Soma is an open-source, self-hostable multi-agent operating system built in Rust. It consolidates the core orchestration daemon (`somad`), standalone Markdown memory service (`engramd`), open wire protocol (`synapse`), client SDKs, and native clients into a single Cargo workspace.

## Workspace Layout

### Rust Workspace Members

| Crate / App | Path | Kind | Purpose |
| --- | --- | --- | --- |
| `synapse` | `crates/synapse` | lib | Open wire protocol types and contracts |
| `somad` | `crates/somad` | lib / bin (`somad`) | Core multi-agent daemon and orchestrator |
| `engram` | `crates/engram` | lib / bin (`engramd`) | Standalone Markdown memory, recall, priming, and workspace docs service |
| `soma-client` | `crates/soma-client` | lib | Rust SDK client for `somad` |
| `engram-client` | `crates/engram-client` | lib | Rust SDK client for `engramd` |
| `heme` | `crates/heme` | lib | Deferred standalone supervised agent loop harness |
| `oxi` | `apps/oxi` | bin (`oxi`) | Native GPUI desktop client |
| `pulse` | `apps/pulse` | bin (`pulse`) | Keyboard-first Ratatui terminal client |

### Non-Cargo Directories

| Path | Purpose |
| --- | --- |
| `apps/raybot` | TypeScript Raycast extension (outside Cargo workspace members) |
| `docs/architecture` | System architecture, security, and authorization specifications |
| `docs/design` | Design and interaction specifications |
| `docs/legacy` | Reference specs, wire schemas, and architecture docs audited from the 8 legacy repositories |

## Architecture Specifications

- [Circles, Vaults & Federated Authorization Specification](docs/architecture/authorization.md) — unified Principal/Circle/Vault model, TOML schemas (Personal, Family, Organization), On-Behalf-Of (`actor ∩ delegator`) scope evaluation, write-back tainting, cross-stack peer grants, and `.ael/` security invariants.

## Design Specifications

- [Oxi & Pulse Design and Interaction Specification](docs/design/oxi-pulse.md) — canonical Phase 3 visual, layout, keyboard, and verification contract for Oxi (GPUI) and Pulse (Ratatui).

## Quickstart

Requires the Rust toolchain pinned in [`rust-toolchain.toml`](./rust-toolchain.toml) (`1.99.1`).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace
cargo test --workspace
```

## Contributing & Governance

- [CONTRIBUTING.md](./CONTRIBUTING.md) — local setup, verification, and commit conventions
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — community expectations
- [SECURITY.md](./SECURITY.md) — private vulnerability reporting
- [docs/legacy/README.md](./docs/legacy/README.md) — legacy repository audit and migration index

## License

MIT — see [LICENSE](./LICENSE).
