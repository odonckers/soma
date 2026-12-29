# Contributing to Soma

Thanks for contributing to Soma!

## Prerequisites

- Rust toolchain (`rust-version = "1.99"`, edition `2024`) with `cargo`, `rustfmt`, and `clippy`

## Workspace Layout

```text
crates/
  synapse/         Open wire protocol connecting clients and daemons
  somad/           Core daemon and multi-agent orchestrator
  engram/          Standalone Markdown memory, recall, priming, and docs daemon (engramd)
  soma-client/     Rust SDK for somad over Synapse
  engram-client/   Rust SDK for engramd over Synapse
  heme/            Deferred standalone supervised agent loop harness
apps/
  oxi/             Native desktop GUI client (Rust + GPUI)
  pulse/           Keyboard-first terminal TUI client (Rust + Ratatui)
  raybot/          Companion Raycast client integration crate
protocol/          Published Synapse wire JSON schemas
docs/
  specs/           Wire, memory, priming, peer, and tool specifications
  reference/       Migrated legacy architecture reference docs
  legacy-audit.md  Consolidation audit of the 8 legacy repositories
```

## Verification

Before opening a pull request, run:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace
cargo test --workspace
```

All workspace crates forbid `unsafe` code (`unsafe_code = "forbid"`) and enable Clippy `all` + `pedantic` warnings.

## Pull Requests and Commits

- Use lowercase [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and PR titles (e.g., `feat: add synapse framing codec`, `docs: update security policy`).
- Keep changes focused and minimal. Update tests and specs alongside code changes.
- By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
