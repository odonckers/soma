# Legacy Repository Audit

This directory preserves reusable non-Blood specifications, JSON schemas, and architecture docs audited from the 8 legacy repositories consolidated into `odonckers/soma`. No Blood language files (`.blood`, `workspace.blood`, `package.blood`, or Blood `package.lock`) were migrated.

| Legacy Repo | License | Migrated Here | Omitted / Deferred |
| --- | --- | --- | --- |
| `odonckers/botd` | MIT | `botd/architecture.md`, `botd/wire.md`, `botd/specs/` (wire, memory, priming + JSON schemas, peer, agent-tools, fixtures), `botd/protocols/` | All `.blood` daemon/CLI/ACP/auth/direct sources and Blood CI/skills; full Rust `somad` implementation deferred to follow-up issues |
| `odonckers/botlib` | MIT | `botlib/protocol/` (`SOURCE`, `client-frame.json`, `server-frame.json`) | All `.blood` client/transport/routing sources; Rust `soma-client` implementation deferred |
| `odonckers/memd` | MIT | `memd/architecture.md`, `memd/evaluations.md` | All `.blood` store/daemon sources and Blood verification suites; Rust `engram` (`engramd`) implementation deferred |
| `odonckers/memlib` | MIT | `memlib/architecture.md` | All `.blood` client/transport sources; Rust `engram-client` implementation deferred |
| `odonckers/heme` | MIT | `heme/conversation.md` | All `.blood` runner/ACP sources and existing `crates/botd-loop*` crates (deferred until after external harness contract lands; workspace lint baseline and `rust-toolchain.toml` adopted) |
| `odonckers/oxi` | MIT | None (reference only) | All `.blood` desktop sources, Swift/macOS/iOS apps, and `apps/desktop` prototype (`rune` git dependency); native GPUI `apps/oxi` implementation deferred |
| `odonckers/pulse` | MIT | None (reference only) | All `.blood` sources and legacy `src/` crate (`botd-client`, `botd-config`, `botd-domain` pinned git dependencies); Ratatui `apps/pulse` implementation deferred |
| `odonckers/raybot` | MIT | Migrated clean TypeScript Raycast extension scaffolding to `apps/raybot/` (kept outside Cargo `members`) | Legacy `.github/workflows`, `AGENTS.md`, `CLAUDE.md` (superseded by root repo hygiene); Synapse protocol update deferred |
