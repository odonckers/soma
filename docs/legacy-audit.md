# Legacy Repository Audit

Audit of the 8 legacy `odonckers/*` repositories consolidated into `odonckers/soma`.

| Repo | Audited HEAD | Stack | Migrated Now | Deferred / Not Migrated & Why |
| --- | --- | --- | --- | --- |
| `odonckers/botd` | `f114c73fe8fc` | Blood daemon + specs | `protocol/client-frame.json`, `protocol/server-frame.json`, `docs/specs/**`, `docs/reference/botd-architecture.md` | Blood implementation (`acp/`, daemon code) is not reused because Soma is Rust-only. |
| `odonckers/oxi` | `e3039b315f9d` | Rust (`apps/desktop`, Rune git dep) | Nothing copied into `apps/oxi` | Legacy prototype depends on `anomalyco/rune` (git rev); Soma targets GPUI instead. |
| `odonckers/pulse` | `3601d69c10a8` | Rust (`ratatui`, `botd-client` git dep) | Nothing copied into `apps/pulse` | Legacy `src/*.rs` imports `botd-client`, `botd-config`, and `botd-domain` from `odonckers/botd` git rev; port once `soma-client` and `synapse` APIs land. |
| `odonckers/heme` | `4516754ea78b` | Rust workspace (`botd-loop`, `botd-loop-tools`, `botd-loop-ffi`) | `docs/reference/heme-conversation.md` | Pure Rust crates exist (with `reqwest`/`uniffi` deps), deferred because external harnesses come first behind Soma's uniform harness contract. |
| `odonckers/botlib` | `55adec88e2ce` | Multi-language SDK specs/schemas | None needed (same canonical schemas migrated from `botd`) | No Rust code present. |
| `odonckers/memd` | `ddc24803ba67` | Blood memory daemon + evals | `docs/reference/memd-architecture.md`, `docs/reference/memd-evaluations.md` | Blood daemon implementation is not reused; port behavior into `crates/engram`. |
| `odonckers/memlib` | `ed602730d3f8` | Blood memory client SDK | `docs/reference/memlib-architecture.md` | Blood client implementation is not reused; port behavior into `crates/engram-client`. |
| `odonckers/raybot` | `880b86d3a626` | TypeScript Raycast extension | None needed (same canonical schemas migrated from `botd`) | TypeScript/React extension remains outside the Rust build; `apps/raybot` holds the companion Cargo crate tracking Synapse version parity. |

## Follow-Up Implementation Notes

- **`crates/synapse` / `crates/soma-client` / `crates/engram-client`:** Implement framing, typed frames, and transport codecs against `protocol/*.json` and `docs/specs/wire/*.md`.
- **`crates/heme`:** When Heme work resumes, port `botd-loop` and `botd-loop-tools` directly from `odonckers/heme` (`4516754ea78b`) behind the uniform harness contract.
- **`apps/pulse`:** Port UI/state modules from `odonckers/pulse` (`3601d69c10a8`) once `soma-client` replaces `botd-client`.
- **`apps/oxi`:** Build directly on GPUI rather than migrating the legacy `rune` desktop prototype.
