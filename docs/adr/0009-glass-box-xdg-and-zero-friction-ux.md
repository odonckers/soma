---
id: ADR-0009
title: Glass-Box XDG Configuration and Zero-Friction Progressive Disclosure
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - docs/architecture/authorization.md
  - docs/architecture/onboarding-discovery.md
  - docs/architecture/terminology.md
  - docs/architecture/profiles-spaces.md
  - docs/architecture/group-chat-pairing.md
  - docs/design/soma-clients.md
  - docs/protocol/synapse.md
  - .ael/system.k
---

# ADR-0009: Glass-Box XDG Configuration and Zero-Friction Progressive Disclosure

## Status

Accepted (2026-12-30).

## Context

Consumer agent tools often hide state in opaque proprietary databases or cloud-only storage, locking out teams and developers who want to inspect, audit, back up, or Git-manage their setup. Conversely, developer-only tools often require hand-writing TOML and paths before the first useful interaction. Soma needs both out-of-the-box simplicity and complete low-level transparency on all Unix platforms, including macOS.

## Decision

1. **Zero-Friction Default:** Downloading and opening Soma must work immediately with zero manual config editing (`mode = "personal"` compile-time expansion). Accepting a family or organization invite automatically configures Tailscale peering, Circles, Vaults, Spaces, and authorized bots over Synapse.
2. **Glass-Box Open Formats:** Store zero configuration, policy, Profile/Space definitions, or durable memory in opaque proprietary blobs or cloud-only state. Use human-readable open formats (**TOML**, **Markdown**, **JSONL**), keeping binary search/index caches strictly disposable and rebuildable.
3. **Pure XDG Base Directory Compliance (Including macOS):** Use standard XDG paths across all Unix platforms, including macOS (not `~/Library/Application Support/Soma`):
   - `$XDG_CONFIG_HOME/soma` (default `~/.config/soma`) — `somad.toml`, `engram.toml`, Profiles, Spaces, policies.
   - `$XDG_DATA_HOME/soma` (default `~/.local/share/soma`) — Engram Markdown vaults, durable memories, workspace docs.
   - `$XDG_STATE_HOME/soma` (default `~/.local/state/soma`) — `owner.json`, clocks, working-self state, audit logs, persistent daemon state.
   - `$XDG_CACHE_HOME/soma` (default `~/.cache/soma`) — strictly disposable rebuildable indexes and caches.
   - `$XDG_RUNTIME_DIR/soma` (fallback `0700` `~/.local/state/soma/run` when `XDG_RUNTIME_DIR` is unset, as on default macOS) — Unix sockets (`somad.sock`) and spawn locks (`desktop-spawn.lock`).
4. **Bidirectional Consistency & Fail-Closed Security:** UI and bot mutations over Synapse persist back to the open-format XDG files, and hand-edited/Git-managed edits are validated fail-closed (`deny_unknown_fields`) on load and reload. Store private keys and secrets owner-only (`0600`) or via OS Keychain references.

## Consequences

### Positive

- First-run and invite acceptance require zero manual file editing while preserving complete inspectability and Git-manageability.
- Identical XDG layout across Linux and macOS simplifies scripting, docs, backups, and support.
- Disposable caches can be deleted safely without losing any durable state.

### Trade-offs & Negative

- macOS users accustomed to `~/Library/Application Support` will find Soma files under `~/.config/soma` and `~/.local/...` instead.
- Daemons must handle atomic file writes and `deny_unknown_fields` validation cleanly when users or Git update files on disk.
