# Contributing to Soma

Thank you for contributing to Soma!

## Prerequisites

- Rust toolchain pinned in [`rust-toolchain.toml`](./rust-toolchain.toml) (`1.99.1` with `rustfmt` and `clippy`).
- For the optional Raycast extension under `apps/raybot`, Node.js and npm.

## Workspace Layout

| Path | Description |
| --- | --- |
| `crates/synapse` | Open wire protocol types and contracts |
| `crates/somad` | Core multi-agent daemon and orchestrator |
| `crates/engram` | Standalone Markdown memory, recall, priming, and workspace docs service (`engramd`) |
| `crates/soma-client` | Rust SDK client for `somad` |
| `crates/engram-client` | Rust SDK client for `engramd` |
| `crates/heme` | Deferred standalone supervised agent loop harness |
| `apps/desktop` | Native GPUI desktop client |
| `apps/tui` | Keyboard-first Ratatui terminal client |
| `apps/raybot` | TypeScript Raycast extension (non-Cargo) |
| `docs/legacy` | Reference specs and architecture docs migrated from legacy repositories |

## Local Verification

Run the same checks enforced in CI before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace
cargo test --workspace
```

## Conventions

- All Rust crates inherit workspace lints from root `Cargo.toml`, including `unsafe_code = "forbid"` and Clippy `pedantic`.
- Commits and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `<type>(<scope>): <summary>` (for example, `feat(synapse): define frame envelope`).
- Keep changes focused and include tests for new behavior.
- No Blood language files belong in this repository.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](./LICENSE).
