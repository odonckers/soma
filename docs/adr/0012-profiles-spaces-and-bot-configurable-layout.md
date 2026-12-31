---
id: ADR-0012
title: Arc/Ardia-Style Profiles, Spaces, Team-Folder Sidebar, and Bot-Configurable Layout
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - docs/architecture/profiles-spaces.md
  - docs/architecture/authorization.md
  - docs/architecture/onboarding-discovery.md
  - docs/protocol/synapse.md
  - docs/design/soma-clients.md
  - .ael/system.k
  - scripts/check_docs.py
---

# ADR-0012: Arc/Ardia-Style Profiles, Spaces, Team-Folder Sidebar, and Bot-Configurable Layout

## Status

Accepted (2026-12-30).

## Context

As users run Soma across personal, family, and work contexts—often connecting a local Soma Node to multiple federated peers—a flat sidebar and single global workspace switcher blur isolation boundaries and bury team structure. Users need a clear mental model for:

1. **Hard contextual isolation** between domains (e.g., Personal vs. Work), including which Nodes, Vaults, recall context, and harness provider defaults (`OOS-28`) apply.
2. **Switchable sidebar organization** grouping bots, teams/squads, and peer Nodes into named Spaces with non-color identity cues, collapsible team folders (lead bot pinned first), and standalone bots alongside them.
3. **Programmatic organization by authorized bots** (e.g., a Chief bot or personal organizer bot managing Spaces, placements, and personas) without granting execution-privilege escalation or introducing client-only state.

Three alternatives were considered and rejected:

1. **Client-only sidebar state (Desktop JSON / plist):** Violates the Synapse-first invariant ([ADR-0003](0003-synapse-open-wire-protocol.md)), causes drift across Desktop, TUI, and upcoming iOS clients, and prevents bots from organizing Spaces over Synapse.
2. **Conflating Space membership with authorization:** Treating a Space as a security boundary duplicates `[circles]` and Vault grants ([ADR-0006](0006-circles-vaults-obo-federated-authorization.md)) and risks accidental privilege grants when reorganizing the sidebar.
3. **Allowing layout/persona permissions to mutate provider execution settings:** Allowing a bot with sidebar-reorganization rights to modify `command`, `args`, `env`, or `profile_id` creates a direct privilege-escalation and isolation-bypass vector against `OOS-28` (`bot_harness_overrides`).

## Decision

We adopt an **Arc/Ardia-inspired Profile → Space → Team Folder / Standalone Bot** model, owned by `somad`, stored in glass-box XDG TOML, exposed exclusively over **Synapse**, and governed by strict monotonic isolation:

1. **Profile owns Spaces and scopes access monotonically:** A **Profile** (`profile_id: Uuid`, `[profiles.<slug>]`) owns its **Spaces** and declares which local/peer Soma Nodes, workspaces, and Vault ceilings are reachable. Profile scope MUST only **narrow** `actor ∩ delegator` access to Vaults, recall, and context (`EffVaultPerms(v)` intersects `ProfileVaultCeiling(P, v)`). **Space membership grants zero access.**
2. **Reuses `[profiles.<slug>]` and global → Profile → bot provider resolution (`OOS-28`):** The spec reuses the shipped `ProfileDefaultsConfig` table (`id`, `display_name`, `harness`, `provider`, `providers`) and preserves Synapse §8.1 `LocalUnixOwner` + `Operator` + local-human + `circle:owner`/direct-`approve` restrictions and write-only `env_keys` redaction.
3. **Team folders & standalone bots:** Inside a Space, visible bots belonging to a squad default to a collapsible `TeamFolder` with the **lead bot pinned first**. Bots outside any squad (or explicitly placed standalone) render cleanly alongside team folders. Placement is organizational only and never changes squad membership or permissions.
4. **Zero client-only state & bot-configurable layout:** Proposed Synapse extension `"profiles_spaces"` exposes read, mutation, reorder, placement, and persona RPCs plus `Catalog` stream updates to both humans and authorized bots (e.g., `profile_layout:write`). Mutations enforce `expected_layout_revision`, idempotency `command_id`, and hash-chained audit records. Layout/persona permission cannot mutate execution settings (`harness`, `provider`) or rebind a bot across Profiles.
5. **Unified client navigation (amended for wireframe alignment, Bot View modes & Lead routing threads):** Soma Desktop (`232 pt` sidebar) and Soma TUI (`22`-col sidebar / `g` switcher) adopt platform-native chrome (macOS traffic lights + sidebar toggle + top-right **Inbox** icon; Windows/Linux sidebar toggle + `...` overflow menu + right-side window controls; **Settings** in the platform menu / `...` overflow / `⌘,`), a Profile-wide cross-node **bot-only Favorites grid** (`Bot` + `node` subtitle), a **node-grouped sidebar** (tapping a `node` opens the **Node Panel** with bots grid, Tasks + Projects + Autopilot, and Documents/Vaults including Shared Terminology/Glossaries; `Team folder ⌄` strictly folds/unfolds with `☆` lead pinned first; compact `△` waiting + in-progress workload chips; drag-and-drop and keyboard task/project assignment), a bottom **Profile-separated Space icon rail** (`○ ☆ | △`), and **three Synapse-driven Bot View layout modes** governed by `bot_role: "worker" | "lead"` and `direct_chat_allowed: bool`:
   - **Mode 1 — Direct-Chat Worker (`bot_role == "worker"`, `direct_chat_allowed == true`):** Opens on the bot's pinned standing orchestrator thread (**`Main chat`**) in the primary pane alongside a right **Auxiliary Panel** (`Assigned tasks`: `Waiting`, `In progress`, `Up next` with clickable/droppable `[ + ]` concurrency slots up to configured limits — server decides start, wait, or queue per target section: `In progress` → start/queue; `Waiting` → wait/queue, never starting execution) and a **context-aware Inspector** (cost/token usage distinguishing unreported from zero, compact live activity log, Next Up items, visibility-filtered outbound `can_talk_to` and inbound `delegated_by` delegation & reach graph excluding private identities/hidden counts, and active Autopilot schedules). Selecting any assigned task switches the primary pane to that task's activity/run stream (without starting work); selecting `Main chat` (`⌥⌘M` / `g o`) returns directly to the standing thread.
   - **Mode 2 — No-Direct-Chat Bot (`direct_chat_allowed == false`):** Omits `Main chat`, lookup, composer, and return shortcuts (enforced server-side with `forbidden`). Flips to master-detail placing Tasks (for workers) or **Project Sets & Assignments** (for leads) in the list pane and selected task/project activity log & detail on the right, landing focus on the list pane.
   - **Mode 3 — Team Lead Bot (`bot_role == "lead"`):** Carries **zero personal worker execution slots** (no personal `In progress` `[ + ]` slots; task/project drops route into squad intake via `target_section: "squad_intake"`). When `direct_chat_allowed == true` (Mode 3a), opens **`Main chat`** alongside a specialized **Lead Auxiliary Panel** (`list_team_assignments` **Project Sets & Assignments** grouped into `Blocked` / `Waiting` / `In progress` / `Review` inside the `360 pt` rail; expanding/selecting a project or wide screens `>= 1280 pt` open a 50/50 split with `Main chat` left and full Kanban board right, or promote the board into the primary canvas where a split cannot fit). Behind a Lead's `Main chat`, `somad` supports WAL-backed **`SessionKind::InternalRoutingThread`** threads **hidden from default sidebar/chat lists**, context-gapped per `(profile_id, project_id)` (honoring `ProfileVaultCeiling` and Engram Vault/glossary/prompt isolation; unresolved inputs stay in a `pending_project` intake state with `internal_thread_id: null` until bound), with two-speed `intake_policy` (`triage_only` default vs. `auto_dispatch`), **two-phase configurable harness/provider/model selection** (`Global → Profile → Per-bot (Lead Main chat) → Lead internal-thread default → Per-project internal-thread override`, persisted in XDG TOML and gated by `OOS-28` / Synapse §8.1 local-human authority with write-only `env_keys` redaction), glass-box inline **routing receipt chips** (`ADR-0009`), and message-bubble drag-and-drop (plus keyboard `m` equivalent) to inspect or reroute without duplicate dispatch.
   Inside Bot View, a header config control (`⌥⌘,` / `C`) exposes full per-bot configuration (`soul.md`, memory/Vault scopes, documents/mounts/glossaries, concurrency limits for workers, delegation permissions, active schedules under `"profiles_spaces"`, and `OOS-28` harness/provider overrides via the separate shipped `"bot_harness_overrides"` RPCs). All Favorites, Space order, Node Panel data, workload counts, concurrency limits, `bot_role`/`direct_chat_allowed` flags, `Main chat` bindings (bot-only lookup, chat-enabled bots only), `list_team_assignments`, internal routing receipts, `intake_policy`, Inspector telemetry/events (echoing client-supplied `selection_generation`, with `active_run_id` live-log routing on queued tasks), delegation graphs, and per-bot config are served/mutated over Synapse with non-color cues, XDG persistence, existing authorization boundaries, and immediate hide/purge of stale tiles, receipts, assignments, and caches on `VisibilityRevoked` or Profile switch. Layout permission (`profile_layout:write`) grants zero dispatch or execution authority.

## Consequences

### Positive

- **Zero client drift & bot-ready organization:** Desktop, TUI, iOS, and authorized bots read and mutate one canonical server-owned layout over Synapse.
- **Stronger isolation without permission duplication:** Profiles reuse `actor ∩ delegator` and `OOS-28` provider layers while keeping Spaces purely organizational.
- **Accessible, cross-client parity:** Non-color cues, deterministic truncation, and exact breakpoint contracts (`1014`/`653`/`652 pt`, `120×36`/`80×24`) work identically across Desktop and TUI, with `OOS-40` delivering the matching runtime implementation and captures.

### Trade-offs & Negative

- **Spec-first staging:** Wire methods under `"profiles_spaces"` are proposed extensions and must fail closed with `UnsupportedCapability` until implemented in `crates/synapse`, `crates/somad`, and client crates.
- **Higher authorization surface to verify:** Separating `profile_layout:write` from `bot_harness_overrides` and maintaining `profile_id` in cache/cursor/draft keys requires dedicated negative and revocation tests during implementation.
