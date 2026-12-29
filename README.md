# Soma

Soma is an open-source, self-hostable multi-agent operating system built in Rust.

## Workspace

| Path | Package | Role |
| --- | --- | --- |
| `crates/synapse` | `synapse` | Published open wire protocol connecting clients and daemons |
| `crates/somad` | `somad` | Core daemon and multi-agent orchestrator |
| `crates/engram` | `engram` (`engramd`) | Standalone Markdown memory, recall, priming, and workspace docs service |
| `crates/soma-client` | `soma-client` | Rust SDK for `somad` over Synapse |
| `crates/engram-client` | `engram-client` | Rust SDK for `engramd` over Synapse |
| `crates/heme` | `heme` | Deferred standalone supervised agent loop harness |
| `apps/oxi` | `oxi` | Native desktop GUI client (Rust + GPUI) |
| `apps/pulse` | `pulse` | Keyboard-first terminal TUI client (Rust + Ratatui) |
| `apps/raybot` | `raybot` | Companion Raycast client integration crate |

## Protocol & Documentation

- `protocol/` — Published Synapse wire JSON schemas (`client-frame.json`, `server-frame.json`)
- `docs/specs/` — Wire, memory, priming, peer, and agent-tool specifications
- `docs/reference/` — Migrated legacy architecture reference docs
- `docs/legacy-audit.md` — Consolidation audit of the 8 legacy repositories

## Development

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Contributing & Security

- [Contributing guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security policy](SECURITY.md)

## License

[MIT](LICENSE)
