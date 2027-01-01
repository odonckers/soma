# Profiles, Spaces, Team-Folder Sidebar, and Bot-Configurable Layout Specification

| Field | Value |
| --- | --- |
| **Spec ID** | `SOMA-SPEC-PROFILES-SPACES` |
| **Version** | `0.1.0` |
| **Status** | Partially Shipped (`profiles_spaces` backend, Synapse wire, and `soma-client` SDK shipped in `OOS-39`; Desktop/TUI UI & `PS-08` captures tracked in `OOS-40`) |
| **Governing ADRs** | [ADR-0003](../adr/0003-synapse-open-wire-protocol.md), [ADR-0005](../adr/0005-engram-dual-scope-documents-and-vaults.md), [ADR-0006](../adr/0006-circles-vaults-obo-federated-authorization.md), [ADR-0008](../adr/0008-cognitect-adrs-and-openid-living-specifications.md), [ADR-0009](../adr/0009-glass-box-xdg-and-zero-friction-ux.md), [ADR-0012](../adr/0012-profiles-spaces-and-bot-configurable-layout.md) |
| **Normative References** | RFC 2119, RFC 8174, [`.ael/system.k`](../../.ael/system.k), [synapse.md](../protocol/synapse.md), [authorization.md](authorization.md), [onboarding-discovery.md](onboarding-discovery.md), [soma-clients.md](../design/soma-clients.md), [multica-carryover.md](../design/multica-carryover.md) |

This document specifies Soma's **Arc/Ardia-inspired Profile → Space → Team Folder / Standalone Bot** model, Profile-level isolation and provider resolution (`OOS-28`), canonical glass-box XDG storage, **proposed** Synapse wire contracts, and **Soma Desktop / Soma TUI** sidebar interaction contracts.

---

## Table of Contents

- [Requirements Notation](#requirements-notation)
- [1. Reference Study: Arc and Ardia](#1-reference-study-arc-and-ardia)
  - [1.1 Observed Arc & Ardia Patterns](#11-observed-arc--ardia-patterns)
  - [1.2 Patterns Soma Adopts, Adapts, and Rejects](#12-patterns-soma-adopts-adapts-and-rejects)
- [2. Canonical Data Model & Unified Worked Example](#2-canonical-data-model--unified-worked-example)
  - [2.1 Hierarchy, Stable IDs, and Ownership](#21-hierarchy-stable-ids-and-ownership)
  - [2.2 Placement vs. Membership, Ordering, and Removal Rules](#22-placement-vs-membership-ordering-and-removal-rules)
  - [2.3 Unified Worked Example (`Work` / `Acme Core`)](#23-unified-worked-example-work--acme-core)
- [3. Profile Isolation & Provider Resolution (`OOS-28`)](#3-profile-isolation--provider-resolution-oos-28)
  - [3.1 Monotonic Profile Scope Narrowing](#31-monotonic-profile-scope-narrowing)
  - [3.2 Reuse of Profile Config Defaults and Execution-Privilege Boundary](#32-reuse-of-profile-config-defaults-and-execution-privilege-boundary)
- [4. Canonical Glass-Box XDG Storage (`ADR-0009`)](#4-canonical-glass-box-xdg-storage-adr-0009)
- [5. Synapse Wire Contract (Proposed Extension `"profiles_spaces"`)](#5-synapse-wire-contract-proposed-extension-profiles_spaces)
  - [5.1 Shipped vs. Proposed Operations](#51-shipped-vs-proposed-operations)
  - [5.2 Authorization, Audit, Concurrency, and Reconnect](#52-authorization-audit-concurrency-and-reconnect)
  - [5.3 Proposed Wire Traces (Unified Worked Example)](#53-proposed-wire-traces-unified-worked-example)
    - [Trace A: Authorized Chief Bot Edit → Second Client Refresh](#trace-a-authorized-chief-bot-edit--second-client-refresh)
    - [Trace B: Denied Cross-Profile Request](#trace-b-denied-cross-profile-request)
    - [Trace C: Revocation Clearing Stale Results](#trace-c-revocation-clearing-stale-results)
    - [Trace D: Worker Bot-Only `Main chat` Lookup, Queued-to-Run Transition & Client-Supplied `selection_generation` (`OOS-48`)](#trace-d-worker-bot-only-main-chat-lookup-queued-to-run-transition--client-supplied-selection_generation-oos-48)
    - [Trace E: Lead `Main chat` Pending Intake → Bound `InternalRoutingThread`, Idempotent Reroute & Mid-Flight Revocation (`OOS-49`)](#trace-e-lead-main-chat-pending-intake--bound-internalroutingthread-idempotent-reroute--mid-flight-revocation-oos-49)
    - [Trace F: Denied `Main chat` Access for `direct_chat_allowed == false` (`OOS-49`)](#trace-f-denied-main-chat-access-for-direct_chat_allowed--false-oos-49)
- [6. Sidebar UX & Interaction Contract (Desktop & TUI)](#6-sidebar-ux--interaction-contract-desktop--tui)
  - [6.1 Reconciled Navigation Order](#61-reconciled-navigation-order)
  - [6.2 Workspace Switching Under a Profile](#62-workspace-switching-under-a-profile)
  - [6.3 Operations, Edge States, and Focus Restoration](#63-operations-edge-states-and-focus-restoration)
  - [6.4 Keyboard Navigation Table](#64-keyboard-navigation-table)
  - [6.5 Worked Viewport Layouts (Unified Worked Example)](#65-worked-viewport-layouts-unified-viewport-worked-example)
    - [Desktop `1014 pt` (3-pane docked — Mode 1 Worker `kit`)](#desktop-1014-pt-3-pane-docked--mode-1-worker-kit)
    - [Desktop `653 pt` (2-pane docked — Mode 1 Worker `kit`)](#desktop-653-pt-2-pane-docked--mode-1-worker-kit)
    - [Desktop `652 pt` (1-pane overlay drawer — Mode 1 Worker `kit`)](#desktop-652-pt-1-pane-overlay-drawer--mode-1-worker-kit)
    - [TUI `120 × 36` (3-pane wide — Mode 1 Worker `kit`)](#tui-120--36-3-pane-wide--mode-1-worker-kit)
    - [TUI `80 × 24` (1-pane stack + switcher — Mode 1 Worker `kit`)](#tui-80--24-1-pane-stack--switcher--mode-1-worker-kit)
- [7. Security Considerations](#7-security-considerations)
- [8. Conformance & Verification Matrix](#8-conformance--verification-matrix)

---

## Requirements Notation

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"NOT RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

Wire payloads marked **`PROPOSED`** are additive Synapse v0.1+ contracts not yet implemented in `crates/synapse` or `crates/somad`. Until implemented and negotiated via `profiles_spaces`, daemons MUST fail closed with `ErrorCode::UnsupportedCapability`.

---

## 1. Reference Study: Arc and Ardia

### 1.1 Observed Arc & Ardia Patterns

| Dimension | Arc Browser ([Arc Help Center](https://resources.arc.net/hc/en-us)) | Ardia Browser ([Spaces & Profiles](https://ardia.dev/docs/spaces-and-profiles), [Shortcuts](https://ardia.dev/docs/shortcuts)) |
| --- | --- | --- |
| **Profile vs. Space relationship** | Separates **Profile** (cookies, logins, history, extensions) from **Space** (sidebar tab group). A Space is bound to a Profile; multiple Spaces MAY share one Profile. | Spaces are backed by Profiles and can either use **isolated** storage or **optionally share logins and history** across selected Spaces/Profiles (rather than forcing unconditional isolation on every Space). |
| **Sidebar switching** | Vertical sidebar with Space switcher icons at the bottom/header, trackpad horizontal swipe, and keyboard cycling (`Ctrl+Tab` / `Cmd+Option+Left/Right`, `Cmd+S` toggle sidebar). | Vertical sidebar with Profile/Space switcher and preserved Arc pinned rows, Favorites, nested folders, and split views. |
| **Visual identity** | Per-Space name, custom icon/monogram, and color/gradient theme. | Preserves imported Space name, icon, color, and gradient theme per Profile/Space. |
| **Isolation & routing** | Cookies/credentials isolated at the Profile boundary; *Air Traffic Control* routes matching URLs to the designated Space/Profile. | Supports both separate Profile storage and optional shared logins/history; imports Air Traffic Control rules in order to route links to matching Profiles. |
| **Keyboard navigation** | `Cmd+T` Command Bar for jumping across tabs, Spaces, and actions; user-remappable shortcuts. | Dedicated profile/space switching shortcuts documented at [`ardia.dev/docs/shortcuts`](https://ardia.dev/docs/shortcuts) (e.g., cycling Spaces/Profiles, direct jump chords, sidebar toggle, and command bar) alongside an optional external CLI for coding agents without built-in AI chat. |
| **Folders & hierarchy** | Collapsible pinned tab folders inside each Space alongside ungrouped pinned and Today tabs. | Imports nested pinned folder hierarchies and Favorites alongside standalone rows. |

### 1.2 Patterns Soma Adopts, Adapts, and Rejects

| Pattern | Soma Decision | Rationale |
| --- | --- | --- |
| **Always-strict Profile isolation** | **Adopt (stricter than Ardia's optional sharing)** | Unlike Ardia's optional shared-login mode, Soma **always** treats a Profile as a hard monotonic isolation boundary (`ProfileVaultCeiling`) aligned with Circles, Vaults, and `OOS-28` provider defaults. |
| **Multiple Spaces per Profile** | **Adopt (Arc model)** | A user in `Work` often groups projects/teams into distinct Spaces (`Acme Core`, `Infra`) under one `Work` isolation ceiling without duplicating provider credentials or Circle grants. |
| **Server-owned state (Synapse)** | **Adapt** | Neither Arc nor Ardia exposes sidebar layout to authorized bots over an open RPC protocol. Soma stores Profiles, Spaces, workspaces, and placements on `somad` so Desktop, TUI, iOS, and authorized bots share one canonical state. |
| **Non-color Space identity cues** | **Adapt** | Arc/Ardia lean on gradient/tint themes. Soma pairs optional `accent_token` with mandatory non-color cues (short monogram/icon badge, e.g., `[AC]`, plus text label) to satisfy WCAG / `NO_COLOR` / ASCII parity (`soma-clients.md` §4.4). |
| **Collapsible folders with pinned lead** | **Adopt & Extend** | Team/squad bots default to a collapsible `TeamFolder` with `lead_bot_id` pinned first; standalone bots sit cleanly beside folders. |
| **Space grants access / Air Traffic Control auto-switching** | **Reject for authz** | Space membership MUST grant zero permissions. Cross-Profile routing MUST fail closed rather than silently moving context or drafts across isolation boundaries. |
| **Built-in AI sidebar** | **Reject (Ardia alignment)** | Layout and navigation are driven by authorized external/local agents over Synapse rather than opaque client-embedded AI state. |

---

## 2. Canonical Data Model & Unified Worked Example

### 2.1 Hierarchy, Stable IDs, and Ownership

```text
Profile (isolation boundary + [profiles.<slug>] provider defaults)
 ├── Nodes (local Soma Node + allowed enrolled peer Hosts reached via local Node)
 ├── Workspaces / Vault Ceiling (monotonic narrowing of actor ∩ delegator)
 └── Spaces (ordered, switchable sidebar groupings; ZERO access grants)
      ├── TeamFolder (collapsible; maps to (host_id, squad_id); lead bot pinned first)
      │    ├── Lead Bot (index 0 when visible)
      │    └── Member Bots (ordered by sort_order, then (host_id, bot_id))
      └── Standalone Bots (placement: "standalone"; clean peer rows alongside folders)
```

| Entity | Stable Identity | Owner | Mutable Label | Purpose |
| --- | --- | --- | --- | --- |
| `Profile` | `profile_id: Uuid` | `somad` | `slug`, `display_name`, `cue`, `accent_token` | Isolation boundary, Vault ceiling, allowed `HostId`s, and `[profiles.<slug>]` provider defaults (`OOS-28`). |
| `FavoriteBotEntry` | `(profile_id, target_host_id, bot_id)` | `somad` | `sort_order` | **Profile-wide, bot-only** Favorite tile pinned from any allowed node in the active Profile; renders `Bot` name + `node` subtitle. Never bleeds across Profiles. |
| `Space` | `space_id: Uuid` | `somad` | `name`, `cue` (monogram/icon), `accent_token`, `sort_order` | Switchable sidebar container scoped to exactly one `profile_id`; rendered in the bottom rail (`○ ☆ \| △`) with a vertical divider separating Profiles. Grants **zero** authorization. |
| `TeamFolder` | `(host_id: HostId, squad_id: Uuid)` | owning `somad` | `display_name`, `collapsed_default` | Sidebar folder nested under its `node` header inside a Space. Tapping **strictly folds/unfolds** it; visible `lead_bot_id` (`☆` / `[lead]`) is pinned at index 0. |
| `StandaloneBot` | `(host_id: HostId, bot_id: Uuid)` | owning `somad` | `display_name`, `persona` | Host-qualified placement of a bot under its `node` header outside any `TeamFolder` inside a Space. |
| `BotWorkload` | `(target_host_id, bot_id)` | owning `somad` | `bot_role`, `direct_chat_allowed`, `waiting_count`, `in_progress_count`, `max_waiting`, `max_in_progress` | Live badge counts (`waiting_count` includes pending Approvals), `bot_role: "worker" \| "lead"` (leads carry zero personal worker execution slots), `direct_chat_allowed: bool`, and optional finite concurrency limits (`None` = unlimited; workers only) driving Auxiliary Panel `[ + ]` slots. |
| `InternalRoutingThread` | `(profile_id, project_id, lead_bot_id, internal_thread_id)` | owning `somad` | `intake_policy`, `routing_revision`, `status`, `harness_override_scope` | WAL-backed `SessionKind::InternalRoutingThread` **hidden from default sidebar/chat lists**. Context-gapped per `(profile_id, project_id)` to isolate Engram Vaults, recall, glossaries, and prompts while honoring `ProfileVaultCeiling`. Unresolved inputs with no `project_id` stay in a WAL-backed **`pending_project`** intake state (`internal_thread_id: null`, zero project context loaded) until resolved or manually routed. Supports independent harness/provider/model selection via `"bot_harness_overrides"`. |
| `RoutingReceipt` | `(receipt_id, command_id)` | owning `somad` | `routing_state`, `intake_policy_applied`, `internal_thread_id?`, `project_id?`, `task_id?`, `target_bot_id?` | Compact glass-box inline chip (`ADR-0009`) emitted in a Lead's `Main chat` whenever unstructured input is stored as `pending_project` or routed to an `InternalRoutingThread`, project, or task. Supports inspection and idempotent rerouting. |
| `HostRef` | `host_id: HostId` (UUID per `crates/synapse/src/ids.rs:169`) | `somad` | `daemon_name` (e.g., `soma-local`, `acme-nas`) | Local node or enrolled peer reached strictly via the local node ([ADR-0007](../adr/0007-apple-first-local-node-and-tailscale-networking.md)). Tapping a node header opens the **Node Panel** (bots grid, Tasks + Projects + Autopilot, Documents/Vaults incl. glossaries). |

1. **Host-qualified identity:** Every bot or squad reference crossing a host boundary MUST use `HostQualifiedId = (host_id: HostId, resource_id: Uuid)` per [onboarding-discovery.md](onboarding-discovery.md#32-host-qualified-identifiers--proposed-catalog-schema). Display labels (`daemon_name`, `ops-peer`) and event issuer (`issuer_host_id`) MUST remain separate from target identity (`target_host_id`).
2. **Valid UUID `HostId`:** `HostId` is a typed UUID wrapper (`crates/synapse/src/ids.rs:169`). Human labels like `soma-local` or `acme-nas` MUST NOT be placed in `host_id` fields on the wire.
3. **Disjoint client state keys:** Clients MUST key view state by `(account_id, profile_id, local_node_id, workspace_id, object_id)` and unsent composer drafts by `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)`, matching [onboarding-discovery.md](onboarding-discovery.md#51-alignment-with-oos-24-profiles--spaces).
4. **Immutable Profile ownership:** A `Space` MUST belong to exactly one `profile_id`. Moving a `Space` between Profiles is disallowed; create a new Space in the target Profile instead so cached drafts and view anchors never migrate across isolation boundaries.

### 2.2 Placement vs. Membership, Ordering, and Removal Rules

1. **Placement vs. Membership:** Squad membership (`squad_members`, `lead_bot_id`) is authoritative in the owning `somad`'s squad registry. A Space's `SpacePlacementHint` (`{ profile_id, space_id, target_host_id, bot_id? | squad_id?, placement: "team_folder" | "standalone", sort_order }`) controls **sidebar organization only** and MUST NOT add/remove Circle grants, Vault permissions, or squad membership.
2. **Default Team Folder rule:** When a visible bot belongs to a squad visible inside the active Profile/Space, it MUST default to `placement: "team_folder"` inside that squad's collapsible folder under its `node` header. Tapping a `TeamFolder` row strictly folds/unfolds it.
3. **Lead pinned first:** Inside an expanded `TeamFolder`, the squad's `lead_bot_id` (if visible to the caller) MUST render at index 0 with an explicit non-color lead indicator (`☆` / `[lead]`). If the lead bot is not visible to the caller, it is omitted **without** leaking its existence or ID (`onboarding-discovery.md` §3).
4. **Profile-wide bot Favorites vs. Space rows:** `FavoriteBotEntry` pins **bots only** across any allowed node in the active `profile_id` and renders `Bot` name + `node` subtitle above the node-grouped Space list. Switching Spaces within the same Profile preserves Favorites; switching Profiles MUST immediately swap Favorites and clear any stale tiles or workload counts from the prior Profile.
5. **Deterministic ordering:** Favorites, Spaces (grouped by `profile_id` in the bottom rail), `node` groups, `TeamFolder`s, `StandaloneBot`s, and non-lead folder members MUST sort by `(sort_order: i32, host_id: HostId, resource_id: Uuid)` ascending.
6. **Removal rules:**
   - **Delete Space:** Removes the Space and its `SpacePlacementHint` rows only. Bots, squads, Vaults, and sessions are **never** deleted; affected bots remain reachable via `Agents & Squads` and default into the Profile's primary Space if requested.
   - **Remove Bot from Squad:** Emits `team_moved` (matching `onboarding-discovery.md` §3) and transitions placement to `standalone` (or removes the row from that folder).
   - **Delete last Profile:** `somad` MUST reject deletion of the last remaining Profile on a node with `ErrorCode::Malformed` / policy rejection (non-retryable) so clients always land in a valid Profile.
   - **Hide empty folders:** A `TeamFolder` with zero visible bots for the caller MUST be omitted from the serialized catalog (no existence oracle).

### 2.3 Unified Worked Example (`Work` / `Acme Core`)

Every TOML excerpt (Section 4), wire trace (Section 5), and viewport layout (Section 6) renders this **exact same canonical state**:

- **Local Host:** `daemon_name = "soma-local"`, `host_id = "01950000-0000-7000-8000-00000000a001"`
- **Peer Host (reached via Local Host):** `daemon_name = "acme-nas"`, `host_id = "01950000-0000-7000-8000-00000000a002"` (display summary: `ops-peer`)
- **Active Profile:** `Work` (`slug = "work"`, `profile_id = "01950000-0000-7000-8000-000000000101"`)
  - Secondary Profile (isolated): `Personal` (`slug = "personal"`, `profile_id = "01950000-0000-7000-8000-000000000102"`)
- **Local Workspaces under `Work`:**
  - Active Workspace: `oos` (`workspace_id = "01950000-0000-7000-8000-00000000b001"`)
  - Secondary Workspace: `infra` (`workspace_id = "01950000-0000-7000-8000-00000000b002"`)
- **Active Space:** `Acme Core` (`space_id = "01950000-0000-7000-8000-000000000201"`, non-color cue `[AC]`, `accent_token = "cobalt"`, `layout_revision = 7`)
- **Expanded Team Folder:** `Soma Core` (`target_host_id = "01950000-0000-7000-8000-00000000a001"`, `squad_id = "01950000-0000-7000-8000-000000000301"`, `collapsed_default = false`, `sort_order = 10`)
  1. `clara` (`host_id = "...a001"`, `bot_id = "01950000-0000-7000-8000-000000000011"`, **lead**, `bot_role = "lead"`, `direct_chat_allowed = true`, `intake_policy = "triage_only"`, **zero personal worker execution slots**, pinned first, `sort_order = 0`)
  2. `kit` (`host_id = "...a001"`, `bot_id = "01950000-0000-7000-8000-000000000012"`, member, `bot_role = "worker"`, `direct_chat_allowed = true`, `max_waiting = 5`, `max_in_progress = 3`, `Waiting (1/5)`, `In progress (1/3)`, `Up next (1: OOS-40)`, `sort_order = 10`)
  3. `vex` (`host_id = "...a001"`, `bot_id = "01950000-0000-7000-8000-000000000013"`, member, `bot_role = "worker"`, `direct_chat_allowed = false`, `max_waiting = 3`, `max_in_progress = 2`, `Waiting (1/3: Approval audit note)`, `In progress (0/2)`, `Up next (1: OOS-41)`, `sort_order = 20`)
- **Standalone Bot (on peer):** `dr-eggbot` (`target_host_id = "01950000-0000-7000-8000-00000000a002"`, `bot_id = "01950000-0000-7000-8000-000000000014"`, `bot_role = "worker"`, `direct_chat_allowed = true`, `placement = "standalone"`, `sort_order = 20`)
- **Additional fixture (Mode 3b reference):** `ops-lead` (`host_id = "...a001"`, `bot_id = "01950000-0000-7000-8000-000000000015"`, `bot_role = "lead"`, `direct_chat_allowed = false`, zero personal worker execution slots)

**Four-Combination `(bot_role, direct_chat_allowed)` Matrix (`OOS-49`):**

| `bot_role` | `direct_chat_allowed` | Layout Mode | Fixture | Primary Entry & Focus | Workload & Drop Behavior |
| --- | --- | --- | --- | --- | --- |
| `"worker"` | `true` | **Mode 1 — Direct-Chat Worker** | `kit` | Opens `Main chat` in Main; focus lands in Main (`OOS-48` contract). | Personal `Waiting` / `In progress` / `Up next` with `[ + ]` slots; drops target bot slots. |
| `"worker"` | `false` | **Mode 2 — No-Direct-Chat Worker** | `vex` | No `Main chat`, composer, or `⌥⌘M`/`g o` shortcut. Master-detail: Tasks list (left) → Task detail (right); focus lands on list. | Personal `Waiting` / `In progress` / `Up next` with `[ + ]` slots; selection never starts work. |
| `"lead"` | `true` | **Mode 3a — Chat-Enabled Team Lead** | `clara` | Opens `Main chat` with Lead Auxiliary (`Project Sets & Assignments`) rail, 50/50 Kanban split at `>= 1280 pt`, or promoted board; focus lands in Main. | **Zero personal execution slots.** Drops route to squad intake (`list_team_assignments`). Hidden `InternalRoutingThread` + inline routing receipts. |
| `"lead"` | `false` | **Mode 3b — No-Direct-Chat Team Lead** | `ops-lead` | No `Main chat`, composer, or `⌥⌘M`/`g o` shortcut. Master-detail: Project Sets/Assignments (left) → Project/task detail (right); focus lands on list. | **Zero personal execution slots.** Drops route to squad intake. Selection never starts work. |

---

## 3. Profile Isolation & Provider Resolution (`OOS-28`)

### 3.1 Monotonic Profile Scope Narrowing

Extending [authorization.md](authorization.md#32-monotonic-effective-scope-lattice-equations), when a request executes under active Profile `P`, `somad` MUST intersect the Profile's ceiling **strictly monotonically** before minting Ed25519-signed `ScopeAssertion` envelopes for `engramd`:

```text
EffVaultPerms(v, P) = Norm(
    Grants(A)[v]
    ∩ ⋂_{d in D} Grants(d)[v]
    ∩ ⋂_{u in V} Grants(u)[v]
    ∩ WsCeiling(W, v)
    ∩ PeerCeiling(G_peer, v)
    ∩ ProfileVaultCeiling(P, v)
    ∩ LocalVaultCeiling(v)
)
```

1. **Narrowing only:** `ProfileVaultCeiling(P, v)` MUST NOT widen `Grants(A)[v]`, `Grants(d)[v]`, `Grants(u)[v]`, `WsCeiling`, or `PeerCeiling`. An omitted Vault in `P.allowed_vaults` (when declared) evaluates to `∅` (fail closed).
2. **Recall & context isolation:** Early-turn `Prime`, recall searches, terminology lookups (`SOMA-SPEC-TERMINOLOGY`), and session history queries MUST carry `profile_id` inside the bound scope so memories and Vault documents from `profile:personal` never leak into `profile:work` (and vice versa).
3. **Space grants zero access:** Placing a bot or referencing a peer host inside a `Space` MUST NOT grant `Circle`, `Vault`, or `TrackerPerm` permissions.

### 3.2 Reuse of Profile Config Defaults and Execution-Privilege Boundary

Soma already ships `ProfileDefaultsConfig` (`[profiles.<slug>]`) in `crates/somad/src/config.rs` (`OOS-28`). This specification **reuses** its existing fields and layers proposed Profile/Space fields additively:

| Field | Status | Description |
| --- | --- | --- |
| `id` | **Shipped (`OOS-28`)** | Stable `Uuid` (`profile_id`). |
| `display_name` | **Shipped (`OOS-28`)** | Human-readable Profile label (e.g., `"Work"`). |
| `harness` | **Shipped (`OOS-28`)** | Optional default harness profile name. |
| `provider` | **Shipped (`OOS-28`)** | Optional default `ProviderOverrideConfig` (`command`, `args`, `env`). |
| `providers` | **Shipped (`OOS-28`)** | Optional per-`HarnessKind` `ProviderOverrideConfig` map. |
| `cue` / `accent_token` | **Proposed** | Optional non-color monogram/icon badge and sRGB token hint on the Profile table. |
| `allowed_hosts` | **Proposed** | Optional allowlist of UUID `HostId` values reachable inside this Profile. |
| `allowed_vaults` / `vault_ceiling` | **Proposed** | Optional Vault allowlist and max `VaultPerm` set (`ProfileVaultCeiling`). |
| `spaces` | **Proposed** | Ordered `[[profiles.<slug>.spaces]]` tables owned by this Profile. |

Provider resolution preserves the shipped **3-layer precedence** from `OOS-28` (`crates/somad/src/config.rs:1736–1740,1781–1787`) and extends it additively for **Team Lead two-phase harness/model selection** (`OOS-49`):

1. **Global:** `[harnesses]` (`provider` / `providers.<kind>`)
2. **Profile:** `[profiles.<slug>]` (`provider` / `providers.<kind>`)
3. **Per-bot (Lead `Main chat`):** `[bots.<slug>]` (`provider` / `providers.<kind>`)
4. **Lead internal-thread default:** `[bots.<slug>.internal_routing_provider]` (`harness` / `provider` / `model` — applies to `SessionKind::InternalRoutingThread` for this Lead when no per-thread override is set)
5. **Per-`(profile_id, lead_bot_id, project_id)` internal-thread override:** `[profiles.<profile_slug>.bots.<lead_slug>.internal_routing_projects.<project_slug>]` (`harness` / `provider` / `model` — keyed identically to the RPC so two Leads in the same project never overwrite each other across reload)

Concrete examples: in `work`, `clara` can run **`Antigravity`** in `Main chat` (layer 3) while `clara`'s `acme-core` `InternalRoutingThread` runs **`Opus`** (layer 5), a second Lead (`ops-lead`)'s `acme-core` `InternalRoutingThread` runs **`Haiku`** (layer 5, distinct key), and `clara`'s mechanical/strict-prompt project (`ops-chores`) runs **`Haiku`** (layer 5). Clearing `clara`'s `acme-core` override leaves `ops-lead`'s `acme-core` override untouched.

**Execution & Redaction Invariants (Synapse §8.1):**
- **Full local-human gate applies to ALL bot, Lead internal-thread, per-project internal-thread, AND Profile execution settings:** Creating or updating Profile execution settings (`harness`, `provider`, `providers`) via `create_profile` / `update_profile`, as well as calling `get_bot_harness_config` / `set_bot_harness_config` (across `scope: "main_chat" | "internal_routing_default" | { "internal_routing_project": project_id }`), MUST require `TransportTrust::LocalUnixOwner`, `ConnectionRole::Operator`, an authenticated local human identity, AND `circle:owner` (or direct `approve` grant on the target bot for bot-level RPCs).
- **Remote-owner denial:** A **remote** human `circle:owner` connecting over TLS/Tailscale MUST be denied with `ErrorFrame { code: "forbidden", retryable: false }` when attempting to create or modify Profile `harness`, `provider`, or `providers` (since bots inherit `profiles.<slug>.provider.command` / `args` / `env`).
- **Redaction:** Responses, events, and WAL/audit entries MUST return redacted `ProviderOverrideSummary` values containing sorted `env_keys` only — **never** raw environment variable values.
- **No escalation via layout permission:** A bot or principal holding `profile_layout:write` (or persona-editing permission) MUST NOT be permitted to modify `harness`, `provider` (`command`, `args`, `env`), `allowed_hosts`, `allowed_vaults`, `vault_ceiling`, or rebind a bot's `profile_id` to escape Profile isolation. Such attempts MUST fail closed with `code: "forbidden"` and emit a denied audit event.

---

## 4. Canonical Glass-Box XDG Storage (`ADR-0009`)

Zero Profile, Space, folder, or bot-persona state may live solely in a client plist, SQLite file, or browser storage. Canonical state lives in standard XDG TOML on `somad`:

- **Authoritative config:** `${XDG_CONFIG_HOME:-~/.config}/soma/somad.toml` (written atomically with mode `0600` when provider overrides are present).
- **Audit & ephemeral cache:** `${XDG_STATE_HOME:-~/.local/state}/soma/audit.jsonl` (hash-chained, redacted) and disposable layout indexes.

Notice that all proposed Profile-level keys (`cue`, `accent_token`, `allowed_hosts`, `allowed_vaults`) sit **directly under `[profiles.work]` above `[profiles.work.provider]`**, so `[profiles.work.provider]` remains strictly compliant with `#[serde(deny_unknown_fields)]` on `ProviderOverrideConfig` (`crates/somad/src/config.rs:361–370`).

```toml
# Excerpt of ~/.config/soma/somad.toml matching Section 2.3 (Work / Acme Core).
# Commented keys marked PROPOSED are additive to shipped OOS-28 ProfileDefaultsConfig.

[profiles.work]
id = "01950000-0000-7000-8000-000000000101"
display_name = "Work"
harness = "claude_code"
# PROPOSED Profile-level keys (kept above [profiles.work.provider]):
# cue = "WK"
# accent_token = "cobalt"
# allowed_hosts = [
#   "01950000-0000-7000-8000-00000000a001", # soma-local
#   "01950000-0000-7000-8000-00000000a002", # acme-nas
# ]
# allowed_vaults = ["vault:acme-docs", "vault:soma-core"]

[profiles.work.provider]
command = "/opt/bin/claude-work"
args = ["--profile", "work"]
env = { CLAUDE_CONFIG_DIR = "/Users/owner/.claude-work" }

# [[profiles.work.favorites]]
# target_host_id = "01950000-0000-7000-8000-00000000a001"
# bot_id = "01950000-0000-7000-8000-000000000011" # clara (soma-local)
# sort_order = 0
#
# [[profiles.work.favorites]]
# target_host_id = "01950000-0000-7000-8000-00000000a002"
# bot_id = "01950000-0000-7000-8000-000000000014" # dr-eggbot (acme-nas)
# sort_order = 10
#
# Role, direct-chat policy, and intake policy (PROPOSED):
# [bots.clara]
# bot_role = "lead"              # zero personal worker execution slots
# direct_chat_allowed = true
# intake_policy = "triage_only"  # default; "auto_dispatch" for clear authorized work
#
# [bots.kit]
# bot_role = "worker"
# direct_chat_allowed = true
#
# [bots.vex]
# bot_role = "worker"
# direct_chat_allowed = false    # Mode 2 master-detail; Main chat denied server-side
#
# Optional per-worker concurrency limits (omit key = unlimited in TOML; wire uses JSON null).
# Leads (bot_role = "lead") carry zero personal worker execution slots.
# [bots.kit.concurrency]
# max_waiting = 5
# max_in_progress = 3
#
# [bots.vex.concurrency]
# max_waiting = 3
# max_in_progress = 2
#
# Optional per-project intake policy override (overrides lead.intake_policy when resolved):
# [projects.acme-core]
# intake_policy = "auto_dispatch"
#
# PROPOSED Two-phase Team Lead harness/model selection (OOS-49, gated by OOS-28 / Synapse §8.1):
# Precedence: Global -> Profile -> Per-bot (Lead Main chat) -> Lead internal-thread default -> Per-project internal-thread override
#
# [bots.clara.provider]                     # Layer 3: Lead Main chat (e.g., Antigravity)
# command = "/opt/bin/antigravity"
# args = ["--mode", "orchestrator"]
#
# [bots.clara.internal_routing_provider]    # Layer 4: Lead default for InternalRoutingThread
# harness = "claude_code"
# model = "sonnet"
#
# [profiles.work.bots.clara.internal_routing_projects.acme-core]   # Layer 5: keyed by (profile, lead, project)
# harness = "claude_code"
# model = "opus"
#
# [profiles.work.bots.ops-lead.internal_routing_projects.acme-core] # Layer 5: distinct key for second Lead
# harness = "claude_code"
# model = "haiku"
#
# [profiles.work.bots.clara.internal_routing_projects.ops-chores]  # Layer 5: mechanical/strict-prompt project
# harness = "claude_code"
# model = "haiku"
#
# PROPOSED Space & host-qualified placement tables:
# [[profiles.work.spaces]]
# space_id = "01950000-0000-7000-8000-000000000201"
# name = "Acme Core"
# cue = "AC"
# accent_token = "cobalt"
# sort_order = 0
#
# [[profiles.work.spaces.placements]]
# target_host_id = "01950000-0000-7000-8000-00000000a001"
# squad_id = "01950000-0000-7000-8000-000000000301"
# placement = "team_folder"
# collapsed_default = false
# sort_order = 10
#
# [[profiles.work.spaces.placements]]
# target_host_id = "01950000-0000-7000-8000-00000000a002"
# bot_id = "01950000-0000-7000-8000-000000000014"
# placement = "standalone"
# sort_order = 20
```

---

## 5. Synapse Wire Contract (Proposed Extension `"profiles_spaces"`)

### 5.1 Shipped vs. Proposed Operations

| Operation | Status | Capability | Auth Gate / Notes |
| --- | --- | --- | --- |
| `get_bot_harness_config` / `set_bot_harness_config` | **Shipped (`OOS-28`)** (+ **PROPOSED** `scope` & `model`) | `bot_harness_overrides` | Synapse §8.1: `LocalUnixOwner` + `Operator` + local human + `circle:owner`/direct `approve`; redacted `env_keys`. **PROPOSED (`OOS-49`)** additive extensions to shipped `BotProviderOverride`, `ProviderOverrideSummary`, and `BotHarnessConfigView` (`crates/synapse/src/somad/mod.rs:604–655`): (1) optional **`scope`** selects `"main_chat"` (default), `"internal_routing_default"`, or `{ "internal_routing_project": project_id }` (unique because at most one `SessionKind::InternalRoutingThread` exists per `(profile_id, lead_bot_id, project_id)`); (2) optional **`model: Option<String>`** on `BotProviderOverride` (write), `ProviderOverrideSummary` (read), and **`effective_model: Option<String>`** on `BotHarnessConfigView` — write `"opus"` or `"haiku"` while keeping `harness = "claude_code"`, send `model: null` to clear just the model override, or `clear_override: true` to remove the entire scoped override and inherit from the parent layer. A model-only edit to `{ "internal_routing_project": project_id }` leaves `Main chat` and all other projects unchanged. |
| `list_bots`, `list_sessions`, `get_thread_history` | **Shipped** | core `somad` | Existing flat/session RPCs retained for compatibility. |
| `engram_doc_gateway` | **Shipped** | core `somad` | Dual-scope Vault docs gateway. |
| `list_profiles` / `get_profile` | **PROPOSED** | `profiles_spaces` | Returns authorized Profiles (`profile_id`, `slug`, `display_name`, `cue`, `accent_token`, `layout_revision`, allowed UUID `host_ids`). Never exposes raw provider `env`. |
| `create_profile` / `delete_profile` | **PROPOSED** | `profiles_spaces` | Human `circle:owner` only. Rejects deleting the last Profile. Setting `harness`, `provider`, or `providers` on creation MUST additionally satisfy the full Synapse §8.1 local-human gate (`LocalUnixOwner` + `Operator` + local human); remote human owners fail closed with `forbidden`. |
| `update_profile` | **PROPOSED** | `profiles_spaces` | **Safe display fields** (`display_name`, `cue`, `accent_token`): `profile_layout:write` on that `profile_id` (callable by authorized bots, e.g., Chief bot). **Binding/isolation fields** (`slug`, `allowed_hosts`, `allowed_vaults`, `vault_ceiling`): human `circle:owner` only. **Execution settings** (`harness`, `provider`, `providers`): full Synapse §8.1 local-human gate (`LocalUnixOwner` + `Operator` + local human + `circle:owner`); remote human owners and `profile_layout:write` bots fail closed with `forbidden`. |
| `list_spaces` / `create_space` / `update_space` / `reorder_spaces` / `delete_space` | **PROPOSED** | `profiles_spaces` | Scoped to one `profile_id`. Requires `profile_layout:write` on that Profile. Drives bottom rail ordering (`○ ☆ \| △`). |
| `list_favorites` / `pin_favorite_bot` / `unpin_favorite_bot` / `reorder_favorites` | **PROPOSED** | `profiles_spaces` | Scoped to one `profile_id`. **Bots only** (rejects non-bot IDs and cross-Profile hosts/bots). Returns `Bot` name + `node` (`daemon_name`) subtitle. |
| `get_node_panel` | **PROPOSED** | `profiles_spaces` | Returns authorized Node Panel data for `(profile_id, target_host_id)` via the local node: bots grid (with availability + `waiting_count` / `in_progress_count` / limits), Tasks, Projects, Autopilot schedules, and Documents / Vaults (including Shared Terminology / Glossaries). |
| `get_bot_assigned_tasks` / `set_bot_concurrency_limits` | **PROPOSED** | `profiles_spaces` | Returns `bot_role`, `direct_chat_allowed`, and (for workers) `Waiting` (incl. Approvals), `In progress`, and `Up next` lists with `max_waiting` / `max_in_progress` (`Option<u32>`) and `capacity_revision`. Leads (`bot_role == "lead"`) always return zero personal worker execution slots (`max_waiting: null`, `max_in_progress: null`, `slots_disabled: true`). Limit mutations require owner/admin gate (`profile_layout:write` alone denied). |
| `list_team_assignments` | **PROPOSED** | `profiles_spaces` | Returns squad **Project Sets & Assignments** for `(profile_id, target_host_id, squad_id)` (`lead_bot_id?: Uuid` optional — **not required** when `visible_lead_bot_id` is `null` in catalog case 6) grouped into **`Blocked`**, **`Waiting`**, **`In progress`**, and **`Review`**, with per-project Kanban lanes/items, `intake_policy`, and **viewer-scoped `squad_intake_revision: u64`**. The revision is computed strictly over the caller's authorized visible intake projection (initialized at `0` even with zero chats or prior receipts) and **does NOT advance** when an invisible project changes (zero hidden-count oracle). Unauthorized projects, bots, and counts are omitted completely. |
| `get_bot_inspector_snapshot` / `BotInspector` subscription | **PROPOSED** | `profiles_spaces` | Keyed by `(profile_id, target_host_id, bot_id, selection)` plus **client-supplied `selection_generation: u64`**, which `somad` echoes verbatim on the snapshot reply and every event. Returns `bot_role` and `direct_chat_allowed`. `selection` is `{ kind: "main_thread", thread_id?: Uuid }` (omitting `thread_id` performs a **bot-only lookup** without requiring `list_sessions`, which caps at 500 with no paging/bot selector — **denied server-side with `ErrorFrame { code: "forbidden", retryable: false }` when `direct_chat_allowed == false`**) or `{ kind: "task", task_id: Uuid, run_id?: Uuid }` (where `task_id` maps directly to `issue_id` and `run_id` is `null` when queued/waiting with no active run). Returns `main_thread_binding: { session_id, thread_id, label }` (omitted/null when `direct_chat_allowed == false`), echoed `selection_generation`, `cost_usage` (explicitly distinguishing `cost_status: "reported"` with `amount_micros: u64` from `cost_status: "unreported"` with `amount_micros: null` — never encoding unreported cost as zero), compact live `activity[]`, `up_next[]`, `active_schedules[]`, `active_run_id: Option<Uuid>` (emitted when a queued task starts or retries with a new `run_id` so clients attach/replace the live log stream without reselecting — buffering, deduplicating, and detecting gaps by dense **`(run_id, run_seq)`** while keeping the sparse event-envelope replay cursor `sequence` separate), and `delegation_graph` (`can_talk_to[]` outbound bots/squads/peers filtered by `bot_rights ∩ viewer_visibility`; `delegated_by[]` visible active human/bot delegators under OBO or lead-bot hierarchy). Excludes private identities and hidden counts. |
| `route_main_chat_input` / `reroute_routing_receipt` | **PROPOSED** | `profiles_spaces` | Backs Team Lead **`SessionKind::InternalRoutingThread`** routing and manual reroute (message-bubble drag-and-drop or keyboard `m`). Accepts `command_id`, **`expected_routing_revision`**, `profile_id`, `lead_bot_id`, `message_id`, optional target `project_id` or `target_bot_id`, and resolves `intake_policy` (`project > lead > "triage_only"`). **Unresolved inputs (no project selected or inferred)** stay in a WAL-backed **`pending_project`** state with `internal_thread_id: null`, `project_id: null`, `intake_policy_applied: "triage_only"` and load **zero** project Vault/recall/glossary/prompt context until a project is later resolved or manually bound. **Hidden from default `list_sessions` unless explicit authorized `include_internal_routing: true`.** Emits/updates a WAL-backed inline `RoutingReceipt` (`receipt_id`, `command_id`, `routing_revision`, `internal_thread_id?`, `intake_policy_applied`, `project_id?`, `project_label?`, `task_id?`, `target_bot_id?`, `status: "pending_project" \| "triaged" \| "dispatched" \| "superseded" \| "revoked"`). Rechecks OBO and `ProfileVaultCeiling` on every route, inspection, and reroute; idempotent `command_id` prevents duplicate dispatch on replay. |
| `get_bot_config` / `update_bot_config` | **PROPOSED** | `profiles_spaces` | Per-bot inspection and configuration over Synapse persisting to XDG TOML / Engram files: `soul.md` (with optimistic `expected_revision`), accessible memory/Vault scopes (`actor ∩ delegator ∩ ProfileVaultCeiling`), accessible documents/mounted dirs/glossaries, delegation permissions, concurrency limits (owner/admin gate, workers only), `intake_policy` (leads), and active Autopilot schedules. **Does NOT carry raw harness/provider/model override reads or writes:** the Harness / Provider Overrides section inside Bot Config (including Lead two-phase `Main chat` vs. `internal_routing_default` and per-project `internal_routing_project` overrides) calls `get_bot_harness_config` / `set_bot_harness_config` under separate capability `"bot_harness_overrides"` (Synapse §8.1 local-human gate & `env_keys`-only redaction). When `"bot_harness_overrides"` is absent, that section renders unavailable even if `"profiles_spaces"` is negotiated. `profile_layout:write` alone CANNOT mutate execution settings, Vault ceilings, or concurrency limits. |
| `assign_task_to_slot` / `assign_project_to_bot_or_team` | **PROPOSED** | `profiles_spaces` | Backing RPCs for drag-and-drop & keyboard assignment (`m` / `A`). Accepts `command_id`, **`expected_capacity_revision`** (workers — tracks limit *config* only, not live occupancy) or **`expected_intake_revision`** (squad intake — from viewer-scoped `list_team_assignments.squad_intake_revision`), and `target_section: "waiting" \| "in_progress" \| "squad_intake"`. **Caller must hold task/project/bot dispatch permission** (`profile_layout:write` grants zero dispatch authority). For **workers (`bot_role == "worker"`)**: `"in_progress"` → start or queue in `Up next` (`outcome: "queued_slot_full"` when full); `"waiting"` → place in `Waiting` or queue (**never** starts execution); `"squad_intake"` fails closed with `malformed`. For **Team Leads (`bot_role == "lead"`, both Mode 3a and Mode 3b) or Team Folders (`target_host_id`, `squad_id` with no `lead_bot_id` required)**: `"squad_intake"` inserts the task into the squad's intake/assignment queue surfaced by `list_team_assignments` (advancing **only** the visible intake projection's `squad_intake_revision`, zero personal worker slot or run created; on stale `expected_intake_revision` from a concurrent visible intake change, returns `revision_conflict` so the client refreshes `list_team_assignments`); sending personal `"waiting"` or `"in_progress"` slot targets to a Lead fails closed with `malformed`. `assign_project_to_bot_or_team` targeting a Lead or team folder (`squad_id`, no `lead_bot_id` required) routes the project into squad intake rather than assigning to an individual worker bot. |
| `place_bot` / `reorder_team_folder` / `update_bot_persona` | **PROPOSED** | `profiles_spaces` | Accepts host-qualified `(target_host_id: HostId, bot_id \| squad_id)`. Callable by authorized bots (e.g., Chief bot) holding `profile_layout:write`. Cannot mutate `harness`, `provider`, or `profile_id`. |
| `get_catalog` / `Catalog` subscription | **PROPOSED** | `profiles_spaces` / `catalog_v1` | Aligned with [onboarding-discovery.md](onboarding-discovery.md#3-authorized-bot-team--space-discovery-catalog). Binds `{ profile_id, workspaces_by_host }` into `CursorBinding`; pushes sparse updates for Favorites, Space order, workload counts, and concurrency limits. |

### 5.2 Authorization, Audit, Concurrency, and Reconnect

1. **Permission separation:**
   - `profile_layout:write` (scoped to a single `profile_id`) allows updating **safe Profile display metadata** (`display_name`, `cue`, `accent_token` via `update_profile`), creating/renaming/reordering Spaces, pinning/reordering **bot-only Favorites** within the active Profile, toggling `collapsed_default`, placing visible host-qualified bots (`team_folder` ↔ `standalone`), reordering non-lead members, and editing non-security persona metadata (`display_name`, `avatar_cue`, `bio`). **`profile_layout:write` grants ZERO task/project dispatch, approval, or execution authority.**
   - Profile binding/isolation fields (`slug`, `allowed_hosts`, `allowed_vaults`, `vault_ceiling`, `create_profile`, `delete_profile`) require human `circle:owner` **only** (non-owners and `profile_layout:write` bots fail closed with `forbidden`).
   - Concurrency limit overrides (`set_bot_concurrency_limits`) require human `circle:owner` or explicit admin policy (and fail closed with `forbidden` for `profile_layout:write` bots).
   - `bot_harness_overrides` AND Profile execution-setting mutations (`harness`, `provider`, `providers`) remain **strictly separate** and require the full Synapse §8.1 local-human gate (`LocalUnixOwner` + `Operator` + authenticated local human + `circle:owner`, with direct bot `approve` applying **only** to bot-level RPCs). A bot holding `profile_layout:write` or a remote human owner MUST NOT mutate execution settings.
2. **Optimistic concurrency & idempotency:** Every mutation carries `command_id: Uuid` plus the optimistic revision matching its domain: **layout mutations** (`place_bot`, `reorder_team_folder`, Space/Favorite mutations, `update_bot_persona`) carry `expected_layout_revision: u64`; **routing mutations** (`route_main_chat_input`, `reroute_routing_receipt`) carry `expected_routing_revision: u64`; **squad-intake mutations** (`assign_task_to_slot` with `target_section: "squad_intake"`, `assign_project_to_bot_or_team` targeting a Lead or `squad_id`) carry `expected_intake_revision: u64` sourced from the caller's **viewer-scoped** `list_team_assignments.squad_intake_revision` (keyed by `(profile_id, target_host_id, squad_id)` — **no `lead_bot_id` required**; initialized at `0` even with no chats or receipts; advances **only** on changes inside the caller's authorized visible projection so an invisible project never causes a hidden-count leak or spurious `revision_conflict`); **worker slot/concurrency mutations** (`set_bot_concurrency_limits`, worker `assign_task_to_slot`) carry `expected_capacity_revision: u64`, which **advances only when configured limits (`max_waiting` / `max_in_progress`) change — NOT on live slot occupancy changes**. Therefore, when two clients race on the final worker slot (`4/5 → 5/5`) under unchanged limits, the second client is **not** rejected with `revision_conflict`; `somad` atomically queues exactly one task in `Up next` with no run (`outcome: "queued_slot_full"`). Stale revisions return `ErrorFrame { code: "revision_conflict", retryable: false }`. Duplicate `command_id` retries MUST return the original receipt without duplicating writes.
3. **Audit trail:** Every successful or denied mutation MUST append a redacted entry to the hash-chained audit log recording `actor_principal`, `delegator_chain`, `profile_id`, `space_id?`, `target_host_id?`, `method`, `command_id`, `layout_revision`, `outcome` (`allowed` | `denied`), and `reason_code?`. Raw `env` values MUST NEVER be logged.
4. **Envelope conformance:**
   - Sparse events MUST use `EventEnvelope<T>` (`crates/synapse/src/envelopes.rs:41–50`): `{ subscription_id, previous, sequence, body }`.
   - Errors MUST use top-level `ErrorFrame` (`crates/synapse/src/error.rs:181–190`): `{ id, code, message, retryable }` with lowercase snake_case `code` (`"forbidden"`, `"not_found"`, `"revision_conflict"`).
   - Revocation resyncs MUST use `ResyncFrame` (`crates/synapse/src/envelopes.rs:53–61`): `{ subscription_id, reason: "visibility_revoked", high_water }`.
5. **Client fencing & revocation (`onboarding-discovery.md` §6.1):** Because `ResyncFrame { subscription_id, reason: "visibility_revoked", high_water }` carries **no** per-entity revocation list, and because authorized **private** bots are omitted from `Catalog` (`authorization.md:137`, `onboarding-discovery.md:305`), clients follow the unified 5-step sequence: (1) bump `client_fence_epoch` (never client-side `policy_generation += 1`) and drop stale replies; (2) cancel in-flight ops, **immediately hide** unverified views/caches (including `Main chat` Inspector usage, compact activity, `can_talk_to` / `delegated_by` edges, and Bot Config panels), clear cursors, and **suspend sends** without speculatively deleting drafts; (3) re-subscribe `Catalog` (and active `BotInspector`) with `after: null`; (4) **revalidate** any unlisted quarantined target (such as an exact-resolved private chat) under the current `profile_id` and `client_fence_epoch` via exact resolve / resource permission check; (5) selectively purge drafts/queued writes **only** for confirmed-revoked targets (keeping unresolved ones hidden & suspended), preserve authorized drafts, and restore focus.
6. **Selection-generation fencing, queued-to-run routing & visibility rules for Bot Inspector (`OOS-48`):**
   - **Bot-only `Main chat` lookup:** On fresh open (e.g., from a Favorite tile carrying only `(profile_id, target_host_id, bot_id)`), clients send `selection = { kind: "main_thread" }` (omitting `thread_id`). `somad` resolves and returns `main_thread_binding: { session_id, thread_id, label }` without starting work; the client then subscribes to that authorized thread binding (never relying on `list_sessions`, which caps at 500 with no paging or bot selector).
   - **Client-supplied `selection_generation` echoed by server:** Both `get_bot_inspector_snapshot` and `BotInspector` subscribe requests carry a client-incremented `selection_generation: u64`. `somad` echoes that exact value verbatim on the reply and on every `bot_inspector_updated` event for that subscription. Because the client increments `selection_generation` on every local switch — even if an intermediate request was cancelled before leaving the client (e.g., `Main chat [gen 1] → task [gen 2, cancelled] → Main chat [gen 3]`) — any delayed reply or event stamped with `selection_generation < active_selection_generation` (`1 < 3`) is deterministically dropped.
   - **Queued task → live run stream transition & retry discard:** Every task `selection.task_id` maps directly to `issue_id` for existing Synapse issue updates (`crates/synapse/src/somad/mod.rs`). When a queued/waiting task (`run_id: null`) starts a run, or when a task retries with a new `run_id`, `BotInspector` emits `bot_inspector_updated` carrying the new `active_run_id: Uuid` (plus `selection_generation`). While that task stays open — **without reselecting or starting work** — the client automatically attaches the existing run log stream for `active_run_id` and keys buffered log lines, deduplication, and gap detection by dense **`(run_id, run_seq)`** (keeping the sparse event-envelope replay cursor `sequence` separate so missing `run_seq` lines are never masked by contiguous envelope `sequence` numbers), immediately discarding/replacing buffered lines from any superseded `run_id` so old and new attempts never interleave.
   - `cost_usage` MUST distinguish `cost_status: "reported"` (authoritative provider figure, including `amount_micros: 0` when genuinely free) from `cost_status: "unreported"` (`amount_micros: null`, displayed as unavailable / provider-unreported — never `$0.00`).
   - `delegation_graph.can_talk_to` MUST intersect the bot's own permitted outbound bots, squads, and federated peers with **the viewer's active visibility** under `profile_id`. `delegation_graph.delegated_by` MUST return only **visible, active** human and bot delegators holding live OBO authority or lead-bot hierarchy. Both lists MUST omit private identities and MUST NOT emit hidden/redacted counts (zero existence oracle).
7. **Three Bot View modes, hidden internal routing threads, `intake_policy`, & receipt revocation (`OOS-49`):**
   - **Server-side `direct_chat_allowed` enforcement:** When `direct_chat_allowed == false`, clients MUST omit `Main chat`, `Main chat` lookup, composer, and `⌥⌘M` / `g o` return shortcuts. Server-side calls to `get_bot_inspector_snapshot { selection: { kind: "main_thread" } }` or direct chat sends/subscriptions MUST fail closed with `ErrorFrame { code: "forbidden", retryable: false }` and log a denied audit record.
   - **Lead zero personal execution slots:** When `bot_role == "lead"`, `somad` exposes zero personal worker execution slots (no personal `In progress` `[ + ]` slots). Task/project drops onto a Lead use `assign_task_to_slot` with **`target_section: "squad_intake"`** and `expected_intake_revision` (from `list_team_assignments.squad_intake_revision`, initialized to `0` even with zero chats or receipts) — or `assign_project_to_bot_or_team` targeting the squad intake queue — served by `list_team_assignments`. Sending `"waiting"` or `"in_progress"` personal slot targets to a Lead fails closed with `malformed` without creating any slot or run.
   - **Context-gapped `SessionKind::InternalRoutingThread` & unresolved `pending_project` state:** Behind a Lead's `Main chat`, `somad` maintains WAL-backed `SessionKind::InternalRoutingThread` threads **hidden from default sidebar and `list_sessions` results**. Each internal thread is strictly bound to `(profile_id, project_id)` so Engram Vaults, recall, terminology glossaries, and prompt context never cross project or Profile boundaries, honoring `ProfileVaultCeiling`. **Before a project is resolved** (e.g., `"maybe revisit this"` with no project selected or inferred), `somad` records a WAL-backed **`pending_project`** intake entry (`status: "pending_project"`, `internal_thread_id: null`, `project_id: null`, `intake_policy_applied: "triage_only"`) and loads **zero** project context. Only once a project is resolved or manually bound via `reroute_routing_receipt` does `somad` atomically bind the single `(profile_id, project_id, lead_bot_id, internal_thread_id)` thread.
   - **Two-phase configurable harness/model selection (`OOS-28` extension):** Team Leads independently resolve harness/provider/model for `Main chat` vs. `InternalRoutingThread` (including per-project overrides): `Global → Profile → Per-bot (Lead Main chat) → Lead internal-thread default → Per-project internal-thread override`. Configured via `"bot_harness_overrides"` (`get_bot_harness_config` / `set_bot_harness_config` with optional `scope`), strictly requiring Synapse §8.1 local-human authority and write-only `env_keys` redaction. Layout-only permissions (`profile_layout:write`) and remote human owners fail closed with `forbidden`.
   - **Two-speed `intake_policy` precedence:**
     1. When a target project is resolved and the input is clear, unambiguous, and authorized: **`project.intake_policy` overrides `lead.intake_policy`**, which defaults to **`"triage_only"`**.
     2. When the input is vague/ambiguous or no project is resolved yet: **`"triage_only"` ALWAYS applies** (never auto-dispatches unclear thoughts).
     3. **`"auto_dispatch"`** is permitted **only** for clear, authorized work after rechecking caller OBO authority, `ProfileVaultCeiling`, and dispatch permissions.
   - **Glass-box routing receipts & idempotent reroute (`ADR-0009`):** Each routed input emits a compact inline `RoutingReceipt` chip in `Main chat`. Users may inspect the linked internal thread or reroute a message bubble (drag-and-drop onto a Project in the Lead Auxiliary Panel or a worker bot in the sidebar, or keyboard `m` equivalent). Reroutes carry `command_id` and `expected_routing_revision`: duplicate `command_id` replays return the original receipt with zero duplicate dispatch; stale revisions fail with `revision_conflict`; successful reroutes mark the prior receipt `superseded`.
   - **Revocation during receipt inspection / `list_team_assignments`:** On `ResyncFrame { reason: "visibility_revoked" }`, clients increment `client_fence_epoch`, drop any outstanding receipt inspection or `list_team_assignments` reply stamped below the new epoch, **immediately hide** all unverified routing receipts and assignment rows/counts, revalidate under the active `profile_id` and `client_fence_epoch`, and expose **zero unauthorized project names, IDs, or hidden counts**.

### 5.3 Proposed Wire Traces (Unified Worked Example)

> [!NOTE]
> All JSON frames below are **`PROPOSED`** additive payloads under capability `"profiles_spaces"` and are **not** yet present in `crates/synapse/schema/`. Envelope shapes (`EventEnvelope`, `ErrorFrame`, `ResyncFrame`) match shipped `crates/synapse/src/`.

#### Trace A: Authorized Chief Bot Edit → Second Client Refresh

`clara` (`bot:clara`, holding `profile_layout:write` scoped to `profile:work`) moves peer bot `dr-eggbot` (`target_host_id = "...a002"`, `bot_id = "...0014"`) above `Soma Core` (`sort_order: 5`) inside `Acme Core` (`layout_revision: 7 → 8`). Client B (Soma TUI) is subscribed on `subscription_id: 3` with cursor `sequence: 1041`.

```json
// PROPOSED somad_client (from authorized Chief bot clara)
{
  "frame": "request",
  "id": 41,
  "body": {
    "method": "place_bot",
    "command_id": "01950000-0000-7000-8000-000000000901",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "space_id": "01950000-0000-7000-8000-000000000201",
    "target_host_id": "01950000-0000-7000-8000-00000000a002",
    "bot_id": "01950000-0000-7000-8000-000000000014",
    "placement": "standalone",
    "sort_order": 5,
    "expected_layout_revision": 7
  }
}
```

```json
// PROPOSED somad_server (response to clara)
{
  "frame": "response",
  "id": 41,
  "body": {
    "result": "layout_updated",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "space_id": "01950000-0000-7000-8000-000000000201",
    "layout_revision": 8,
    "issuer_host_id": "01950000-0000-7000-8000-00000000a001",
    "policy_generation": 12
  }
}
```

```json
// PROPOSED somad_server (sparse EventEnvelope pushed to Client B — Soma TUI)
{
  "frame": "event",
  "subscription_id": 3,
  "previous": 1041,
  "sequence": 1042,
  "body": {
    "event": "catalog_updated",
    "issuer_host_id": "01950000-0000-7000-8000-00000000a001",
    "policy_generation": 12,
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "space_id": "01950000-0000-7000-8000-000000000201",
    "layout_revision": 8,
    "changed": [
      {
        "target_host_id": "01950000-0000-7000-8000-00000000a002",
        "bot_id": "01950000-0000-7000-8000-000000000014",
        "placement": "standalone",
        "sort_order": 5
      }
    ]
  }
}
```

Because `previous: 1041` matches Client B's cursor, Soma TUI applies `layout_revision: 8` **in place** (no gap resync), moving peer bot `(…a002, …0014)` ahead of `Soma Core` without disturbing focus or unsent drafts. A local bot sharing UUID `…0014` on `…a001` is untouched.

#### Trace B: Denied Cross-Profile Request

`clara` (scoped to `profile:work`) attempts to place peer bot `(…a002, …0014)` inside `profile:personal` (`01950000-0000-7000-8000-000000000102`):

```json
// PROPOSED somad_client (cross-Profile attempt from clara)
{
  "frame": "request",
  "id": 42,
  "body": {
    "method": "place_bot",
    "command_id": "01950000-0000-7000-8000-000000000902",
    "profile_id": "01950000-0000-7000-8000-000000000102",
    "space_id": "01950000-0000-7000-8000-000000000299",
    "target_host_id": "01950000-0000-7000-8000-00000000a002",
    "bot_id": "01950000-0000-7000-8000-000000000014",
    "placement": "standalone",
    "sort_order": 1,
    "expected_layout_revision": 1
  }
}
```

```json
// Shipped ErrorFrame shape (top-level code/message/retryable, no nested body)
{
  "frame": "error",
  "id": 42,
  "code": "forbidden",
  "message": "cross-profile layout mutation denied",
  "retryable": false
}
```

A redacted audit record logs `actor = bot:clara`, `profile_id = 01950000-0000-7000-8000-000000000102`, `outcome = "denied"`, `reason_code = "forbidden"`. Where returning `forbidden` would confirm existence of an unknown object, `somad` MAY return `not_found`.

#### Trace C: Revocation Clearing Stale Results

An owner revokes `profile:work`'s access to peer `acme-nas` (`01950000-0000-7000-8000-00000000a002`, hosting `dr-eggbot`). Client B had an in-flight `get_catalog` RPC (`id: 43`, stamped `sent_at_fence_epoch: 4`) when `somad` emits `ResyncFrame`:

```json
// Shipped ResyncFrame shape pushed to Desktop & TUI
{
  "frame": "resync",
  "subscription_id": 3,
  "reason": "visibility_revoked",
  "high_water": 1043
}
```

Exact client recovery sequence (aligned with `onboarding-discovery.md` §6.1):

1. **Fence stale replies:** Increment `client_fence_epoch` (`4 → 5`) — do **not** increment server `policy_generation` client-side. When delayed reply `id: 43` (`sent_at_fence_epoch: 4 < 5`) arrives, **silently discard it**.
2. **Quarantine immediately (no speculative deletion):** Cancel in-flight RPCs/subscriptions below epoch `5`. Immediately **hide** unverified views/caches, clear `CursorBinding` sequences, and **suspend** sends / queued offline writes. Do **not** delete drafts yet: revoking *only* `clara`, *only* `dr-eggbot`, or *also* an exact-resolved private chat emits this **identical** `ResyncFrame`.
3. **Resnapshot (`after: null`):** Re-subscribe to `Catalog` with `after: null` at `client_fence_epoch: 5`. Accept the fresh `SnapshotEnvelope` once every entry in `hosts[]` satisfies `host.policy_generation >= known_policy_generation[host.host_id]`, merging epochs via `max(...)`.
4. **Revalidate unlisted targets (never use `cached - catalog`):** Authorized **private** bots are omitted from `Catalog` (`authorization.md:137`, `onboarding-discovery.md:305`). For any quarantined draft/target absent from the refreshed `Catalog`, revalidate it under the current `profile_id` and `client_fence_epoch` via exact resolve / resource permission check. Keep unresolved targets **hidden** with sends **suspended**.
5. **Selective purge & focus restoration:**
   - *Case 1 (`dr-eggbot` revoked; exact-resolved private chat still authorized):* Even though both are absent from `{clara}`, exact resolve confirms the private chat is still authorized—preserve its draft intact! Purge **only** `(…a002, …0014)` cached rows, recall hits, queued writes, and drafts. Restore focus if `dr-eggbot` was focused.
   - *Case 2 (`dr-eggbot` AND private chat both revoked):* Both are absent from `{clara}` and exact resolve fails (`not_found` / `forbidden`) for the private chat—purge **both** targets' cached rows, queued writes, and drafts.
   - *Case 3 (`clara` revoked; `dr-eggbot` still visible):* Under the identical `ResyncFrame`, purge **only** `(…a001, …0011)` state and preserve `dr-eggbot`'s draft; restore focus to next visible sibling (`kit`) → previous sibling → Space heading.

#### Trace D: Worker Bot-Only `Main chat` Lookup, Queued-to-Run Transition & Client-Supplied `selection_generation` (`OOS-48`)

The user freshly opens worker bot **`kit`** (`bot_role = "worker"`, `direct_chat_allowed = true`, `target_host_id = "...a001"`, `bot_id = "...0012"`, `max_waiting = 5`, `max_in_progress = 3`) from a Favorite tile (only `profile_id`, `target_host_id`, `bot_id` are known — **no `thread_id` yet**) with client-supplied `selection_generation: 1`. Later, switching `Main chat (gen 1) → OOS-40 (gen 2, cancelled before send) → Main chat (gen 3)` leaves the client at `selection_generation: 3` on the exact same `Main chat` key:

```json
// PROPOSED somad_client (bot-only Main chat lookup; no thread_id required)
{
  "frame": "request",
  "id": 51,
  "body": {
    "method": "get_bot_inspector_snapshot",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "target_host_id": "01950000-0000-7000-8000-00000000a001",
    "bot_id": "01950000-0000-7000-8000-000000000012",
    "selection_generation": 1,
    "selection": { "kind": "main_thread" }
  }
}
```

```json
// PROPOSED somad_server (echoes selection_generation: 1; supplies main_thread_binding; cost is unreported)
{
  "frame": "response",
  "id": 51,
  "body": {
    "result": "bot_inspector_snapshot",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "target_host_id": "01950000-0000-7000-8000-00000000a001",
    "bot_id": "01950000-0000-7000-8000-000000000012",
    "bot_role": "worker",
    "direct_chat_allowed": true,
    "selection_generation": 1,
    "selection": { "kind": "main_thread", "thread_id": "01950000-0000-7000-8000-000000000701" },
    "main_thread_binding": {
      "session_id": "01950000-0000-7000-8000-000000000601",
      "thread_id": "01950000-0000-7000-8000-000000000701",
      "label": "Main chat"
    },
    "cost_usage": {
      "cost_status": "unreported",
      "amount_micros": null,
      "input_tokens": 0,
      "output_tokens": 0
    },
    "activity": [],
    "up_next": [{ "task_id": "01950000-0000-7000-8000-000000000840", "key": "OOS-40", "run_id": null }],
    "active_schedules": [{ "schedule_id": "01950000-0000-7000-8000-000000000501", "name": "daily triage" }],
    "delegation_graph": {
      "can_talk_to": [
        { "kind": "bot", "target_host_id": "01950000-0000-7000-8000-00000000a001", "resource_id": "01950000-0000-7000-8000-000000000011", "display_name": "clara" },
        { "kind": "bot", "target_host_id": "01950000-0000-7000-8000-00000000a002", "resource_id": "01950000-0000-7000-8000-000000000014", "display_name": "dr-eggbot" }
      ],
      "delegated_by": [
        { "kind": "human", "principal_id": "01950000-0000-7000-8000-000000000001", "display_name": "Owen", "authority": "obo" }
      ]
    },
    "policy_generation": 12
  }
}
```

```json
// PROPOSED somad_server (delayed gen-1 event arriving AFTER return to Main chat at gen 3 -> DROPPED)
{
  "frame": "event",
  "subscription_id": 7,
  "previous": 10,
  "sequence": 11,
  "body": {
    "event": "bot_inspector_updated",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "target_host_id": "01950000-0000-7000-8000-00000000a001",
    "bot_id": "01950000-0000-7000-8000-000000000012",
    "selection_generation": 1,
    "selection": { "kind": "main_thread", "thread_id": "01950000-0000-7000-8000-000000000701" },
    "cost_usage": { "cost_status": "reported", "amount_micros": 140000, "input_tokens": 18200, "output_tokens": 4100 }
  }
}
```

```json
// PROPOSED somad_server (queued task OOS-40 starts -> emits active_run_id; client attaches run log stream)
{
  "frame": "event",
  "subscription_id": 9,
  "previous": 4,
  "sequence": 5,
  "body": {
    "event": "bot_inspector_updated",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "target_host_id": "01950000-0000-7000-8000-00000000a001",
    "bot_id": "01950000-0000-7000-8000-000000000012",
    "selection_generation": 4,
    "selection": { "kind": "task", "task_id": "01950000-0000-7000-8000-000000000840", "run_id": null },
    "active_run_id": "01950000-0000-7000-8000-000000000940"
  }
}
```

Because `event.selection_generation (1) < active selection_generation (3)`, the client **silently rejects** the delayed `gen 1` event even though it targets the exact same `Main chat` key. When viewing queued `OOS-40` (`selection.task_id` == `issue_id`, `run_id: null`) and `somad` emits `active_run_id`, the client automatically attaches the run log stream for `...0940` without reselecting or starting work, discarding any buffered lines from a superseded `run_id` on retry. If a private bot or delegator is invisible to the viewer, `somad` omits it completely from `can_talk_to` / `delegated_by` with no hidden count field.

#### Trace E: Lead `Main chat` Pending Intake → Bound `InternalRoutingThread`, Idempotent Reroute & Mid-Flight Revocation (`OOS-49`)

The user drops ambiguous text (`"maybe revisit this"`) into `clara`'s `Main chat` (`bot_role = "lead"`, `direct_chat_allowed = true`, `intake_policy = "triage_only"`) with **no project selected or inferred**. `somad` first emits a WAL-backed **`pending_project`** receipt (`internal_thread_id: null`, `project_id: null`, zero project context loaded). When the user later drags the message bubble onto `Acme Core` (or presses `m`), `somad` atomically binds one `SessionKind::InternalRoutingThread` for `(profile_id, project_id)` and transitions the receipt to `"triaged"` (`expected_routing_revision: 1`, idempotent `command_id`):

```json
// PROPOSED somad_server (step 1: unresolved input -> pending_project; zero project context loaded)
{
  "frame": "event",
  "subscription_id": 12,
  "previous": 8,
  "sequence": 9,
  "body": {
    "event": "routing_receipt_updated",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "lead_bot_id": "01950000-0000-7000-8000-000000000011",
    "message_id": "01950000-0000-7000-8000-000000001101",
    "receipt": {
      "receipt_id": "01950000-0000-7000-8000-000000001201",
      "command_id": "01950000-0000-7000-8000-000000001301",
      "routing_revision": 1,
      "session_kind": "internal_routing_thread",
      "internal_thread_id": null,
      "intake_policy_applied": "triage_only",
      "project_id": null,
      "project_label": null,
      "task_id": null,
      "target_bot_id": null,
      "status": "pending_project"
    },
    "policy_generation": 12
  }
}
```

```json
// PROPOSED somad_client (step 2: manual route/reroute via drag-and-drop or keyboard 'm'; expected_routing_revision matches §5.2)
{
  "frame": "request",
  "id": 62,
  "body": {
    "method": "reroute_routing_receipt",
    "command_id": "01950000-0000-7000-8000-000000001302",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "lead_bot_id": "01950000-0000-7000-8000-000000000011",
    "message_id": "01950000-0000-7000-8000-000000001101",
    "receipt_id": "01950000-0000-7000-8000-000000001201",
    "expected_routing_revision": 1,
    "project_id": "01950000-0000-7000-8000-00000000c001"
  }
}
```

```json
// PROPOSED somad_server (step 3: atomically bound to (profile_id, project_id) internal thread; routing_revision 1 -> 2)
{
  "frame": "response",
  "id": 62,
  "body": {
    "result": "routing_receipt_updated",
    "receipt": {
      "receipt_id": "01950000-0000-7000-8000-000000001201",
      "command_id": "01950000-0000-7000-8000-000000001302",
      "routing_revision": 2,
      "session_kind": "internal_routing_thread",
      "internal_thread_id": "01950000-0000-7000-8000-000000001401",
      "intake_policy_applied": "triage_only",
      "project_id": "01950000-0000-7000-8000-00000000c001",
      "project_label": "Acme Core",
      "task_id": null,
      "target_bot_id": null,
      "status": "triaged"
    },
    "policy_generation": 12
  }
}
```

Replaying request `62` with the same `command_id` (`...1302`) returns the original `routing_revision: 2` receipt with zero duplicate thread binding or dispatch. A different `command_id` carrying stale `expected_routing_revision: 1` fails with `ErrorFrame { code: "revision_conflict", retryable: false }`.

If `ResyncFrame { reason: "visibility_revoked" }` arrives while a receipt inspection request is in flight (`sent_at_fence_epoch: 5`):
1. Client increments `client_fence_epoch` (`5 → 6`) and drops the delayed receipt response.
2. Client **immediately hides** all unverified `RoutingReceipt` chips and `list_team_assignments` rows/counts.
3. Client revalidates under the current `profile_id` and `client_fence_epoch`; revoked receipts omit `project_id`, `project_label`, `task_id`, and any hidden count (rendering inert `Routing unavailable` only where a message anchor remains, with zero unauthorized metadata).

#### Trace F: Denied `Main chat` Access for `direct_chat_allowed == false` (`OOS-49`)

```json
// PROPOSED somad_client (attempting Main chat lookup on Mode 2 bot vex)
{
  "frame": "request",
  "id": 70,
  "body": {
    "method": "get_bot_inspector_snapshot",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "target_host_id": "01950000-0000-7000-8000-00000000a001",
    "bot_id": "01950000-0000-7000-8000-000000000013",
    "selection_generation": 1,
    "selection": { "kind": "main_thread" }
  }
}
```

```json
// Shipped ErrorFrame shape: server enforces denial even if a client bypasses UI hiding
{
  "frame": "error",
  "id": 70,
  "code": "forbidden",
  "message": "direct chat is disabled for this bot",
  "retryable": false
}
```

---

## 6. Sidebar UX & Interaction Contract (Desktop & TUI)

### 6.1 Reconciled Navigation Order

[soma-clients.md](../design/soma-clients.md#61-sidebar) and this section adopt the wireframe-aligned `232 pt` Desktop sidebar (and `22`-col TUI sidebar / `g` switcher), **superseding** the historical 10-row tree in [multica-carryover.md](../design/multica-carryover.md#information-architecture--navigation-tree): platform chrome + top-right **Inbox** icon (**Settings** in menu bar / `...` overflow / `⌘,`), Profile-wide **bot-only Favorites grid**, **node-grouped rows** (tapping a node header opens the **Node Panel**), fold-only `Team folder ⌄` with `☆` lead pinned first, compact workload chips (`△` waiting incl. approvals + `[n]` in-progress), and the bottom **Profile-separated Space rail** (`○ ☆ | △`):

```text
macOS:   [● ● ●] [◧]                   [Inbox ▾]
Win/Lin: [◧] [...]                 [- □ ×] (right)
──────────────────────────────────────────────────────────
Favorites  (Work Profile · any node · bots only)
  [ clara        ] [ dr-eggbot    ] [ (empty)      ]
  [ soma-local   ] [ acme-nas     ] [              ]
──────────────────────────────────────────────────────────
soma-local  (tap → Node Panel)   ws: oos ▾ (⇧⌘W / g w)
  ▾ [S] Soma Core ⌄                     (fold/unfold only)
      ☆ clara [lead]           △1  [1]
      kit                      △2  [1]
      vex                      △1  [0]
acme-nas    (tap → Node Panel)          [ONLINE]
  dr-eggbot                    [0]
──────────────────────────────────────────────────────────
Spaces:   ○   ☆   |   △                 (| separates Profiles)
```

### 6.2 Workspace Switching Under a Profile

A Profile MAY access multiple workspaces on its local and peer Nodes (e.g., `oos` and `infra` under `Work`). Switching workspaces **does not** switch `profile_id` or `space_id`:

- **Soma Desktop:** Click `ws: oos ▾` (or press `⇧⌘W` / `⌘K` → `Switch workspace…`) and select `infra`. View state and drafts re-key to `workspace_id = infra`.
- **Soma TUI (wide & narrow `80×24`):** Press `g` to open the navigation switcher, then select the **Workspace** section (or press `g w`) and pick `infra` with `↑`/`↓` (`j`/`k`) + `Return`.
- **Synapse effect (`workspaces_by_host`):** Switching `oos` → `infra` on `soma-local` updates the client's active `Catalog` subscription map `workspaces_by_host["01950000-0000-7000-8000-00000000a001"]` from `"01950000-0000-7000-8000-00000000b001"` to `"01950000-0000-7000-8000-00000000b002"` and re-binds `CursorBinding`, keeping `profile_id` and `space_id` unchanged so `Acme Core` stays selected while workspace-scoped Docs/Vaults and Issues refresh cleanly.

### 6.3 Operations, Edge States, and Focus Restoration

| Behavior | Requirement |
| --- | --- |
| **Create Profile / Space** | Available from switcher footer (`+ New Space`, `+ New Profile`) or `⌘K` / `:`. Requires non-empty name and optional non-color cue (auto-derived 2-char monogram if omitted). Opens empty state with `Add bot or team` recovery action. |
| **Switch Profile / Space** | Switches view state keyed by `(account_id, profile_id, local_node_id, workspace_id, object_id)` and restores drafts keyed with `profile_id`. Never flashes or carries over rows from the prior Profile. |
| **Reorder** | Desktop drag-and-drop and keyboard (`⌥↑` / `⌥↓` or move sheet); TUI `J` / `K` inside Space/Sidebar focus. Sends `expected_layout_revision` and rolls back on `revision_conflict` with inline notice. |
| **Collapse / Expand Team Folder** | Tapping a `Team folder ⌄` row (or pressing `←`/`→`, `h`/`l` in TUI) **strictly folds/unfolds** it. Lead bot (`☆` / `[lead]`) remains pinned at index 0 whenever expanded. |
| **Task & Project Assignment** | For **workers (`bot_role == "worker"`)**, dragging a task onto a bot row or `[ + ]` slot (`m` keyboard equivalent) assigns/moves it with `target_section: "waiting" \| "in_progress"` (server decides per target section: `"in_progress"` → start/queue; `"waiting"` → wait/queue, never starting execution). For **Team Leads (`bot_role == "lead"`, Mode 3a or 3b)**, both task drops (`m`) and project drops (`A`) route strictly into **squad intake** (`target_section: "squad_intake"` with `expected_intake_revision` from `list_team_assignments.squad_intake_revision`, or `assign_project_to_bot_or_team` targeting the squad intake queue) — never into personal worker slots. `profile_layout:write` grants zero dispatch authority. |
| **Auxiliary Panel Concurrency Slots** | For **worker** bots (`bot_role == "worker"`), renders pinned **`Main chat`** at top (when `direct_chat_allowed == true`), then `Waiting` (incl. Approvals), `In progress`, and `Up next`. Finite limits show clickable/droppable `[ + ]` boxes for remaining slots (e.g., 1 occupied at limit `3` → `2` `[ + ]` targets). Full capacity shows `Full (N/N)` with zero `[ + ]` boxes; unlimited omits empty slot boxes; stale capacity is reconciled by `somad` (`"in_progress"` → start or queue; `"waiting"` → wait or queue, never starting execution even if `In progress` slots are free). **Leads (`bot_role == "lead"`) carry zero personal worker execution slots**; their Auxiliary Panel displays **`Project Sets & Assignments`** (`Blocked` / `Waiting` / `In progress` / `Review`). |
| **Bot `Main chat`, Master-Detail & Task Takeover (`OOS-48` / `OOS-49`)** | When `direct_chat_allowed == true`, fresh bot open selects pinned **`Main chat`** (standing orchestrator thread) in Main with focus in Main. When `direct_chat_allowed == false` (Mode 2), `Main chat`, composer, and `⌥⌘M`/`g o` are omitted; focus lands directly on the Tasks (or Project Sets) list with selected detail on the right. Activating any assigned task — including queued `Up next` tasks with `run_id: null` — displays that task's activity/run stream (**never** starts work). Selecting **`Main chat`** (`⌥⌘M` / `g o` / click) returns directly to the standing orchestrator thread, restoring row focus, unsent draft, scroll offset, and log `follow` state across switches and resizes (`1440`/`1280`/`1014`/`653`/`652 pt`, `120×36`/`80×24`/`60×16`). |
| **Lead `InternalRoutingThread` & Message-Bubble Reroute (`OOS-49`)** | Unstructured input in a Lead's `Main chat` routes into a hidden WAL-backed `SessionKind::InternalRoutingThread` bound to `(profile_id, project_id)` with `intake_policy` (`project > lead > "triage_only"`), emitting an inline **routing receipt chip** (`ADR-0009`). Users can inspect or drag a message bubble onto a Project in the Lead Auxiliary Panel or a worker bot in the sidebar (keyboard `m` equivalent) to reroute idempotently via `command_id`. |
| **Context-Aware Inspector & Bot Config (`OOS-48`)** | Scopes cost/usage (`unreported` ≠ `$0.00`), compact live activity, `Up next`, `can_talk_to` / `delegated_by` (no private identities or hidden counts), and active Autopilot schedules to the active selection, dropping late events with stale `selection_generation`. Header Bot Config (`⌥⌘,` / `C`) exposes `soul.md`, memory/Vault scopes, documents/mounts/glossaries, `OOS-28` overrides (redacted `env_keys`, local-human gate), concurrency limits, delegation permissions, and schedules — all over Synapse persisting to XDG files. |
| **Stale Tiles & Counts Purge** | Switching Profiles or receiving `ResyncFrame { reason: "visibility_revoked" }` MUST immediately purge stale Favorite tiles, node counts, and `△`/`[n]` workload badges before displaying the refreshed snapshot. |
| **Focus restoration** | Switching Spaces, closing overlays, or receiving `catalog_updated` restores focus to the prior focused ID. If that item was removed or revoked (`visibility_revoked`), focus moves to: next visible sibling → previous visible sibling → Space heading, with accessible announcement. |
| **Long names** | Truncate with single ellipsis (`…` Unicode / `...` ASCII), preserving the non-color Space cue (`[AC]`) and lead badge (`★`/`[lead]`) intact. Never clip stable IDs in detail headers. |
| **Empty states** | *No Spaces:* `No Spaces yet — Create Space`. *Empty Space:* `No bots placed — Open Agents & Squads`. *Empty TeamFolder:* Hidden from sidebar (zero existence oracle). |
| **Offline states** | *Local Node offline:* Inline banner with last synced timestamp, read-only cached tree, and `Retry` (`soma-clients.md` §6). *Peer offline (`acme-nas`):* Local items remain interactive; peer bot row (`dr-eggbot`) shows `[OFFLINE]` text marker (never color alone). |

### 6.4 Keyboard Navigation Table

| Action | Soma Desktop (GPUI) | Soma TUI (Ratatui) | Notes |
| --- | --- | --- | --- |
| Quick Jump (Profiles, Workspaces, Spaces, Bots) | `⌘K` | `:` | Ranked by exact ID, prefix, recency; shows Profile + host provenance before activation. |
| Switch Workspace (under active Profile) | `⇧⌘W` | `g w` | Updates `workspaces_by_host[host_id]` without changing `profile_id` or `space_id`. |
| Next / Previous Space | `Ctrl+Tab` / `Ctrl+Shift+Tab` | `]` / `[` (browse) | Arc-inspired fast Space cycling within active Profile. |
| Jump to Space `1`–`9` | `⌥1`–`⌥9` | `1`–`9` (inside `g` switcher) | Direct jump within active Profile. |
| Open Profile Switcher / Space Rail | Click bottom rail (`○ ☆ \| △`) / `⇧⌘P` | `g P` | Switches isolation boundary cleanly; clears stale Favorites/counts. |
| Open Node Panel | Click `node` header / `Return` | `Return` on `node` header | Shows bots grid, Tasks + Projects + Autopilot, Documents / Vaults (incl. glossaries). |
| Pin / Unpin Favorite Bot | Star / context menu | `F` | Profile-wide, bots only (`Bot` + `node` subtitle). |
| Assign / Move Task | Drag onto bot or `[ + ]` slot / `m` | `m` | Unified picker (`Workflow Status` + `Assignee / Slot`); server decides start, wait, or queue per target section (`Waiting` never starts execution). |
| Assign Project to Bot / Team | Drag onto bot or team / `A` | `A` | Keyboard equivalent of project drag-and-drop; previews target. |
| Open Inbox / Settings | Top-right Inbox icon / menu bar `...` `⌘,` | `g i` / `g ,` | Approvals grouped in Inbox; Settings out of sidebar. |
| Toggle / Focus Sidebar | `⌘B` | `g` | Collapses/expands `232 pt` sidebar; opens TUI switcher when narrow. |
| Collapse / Expand Team Folder | `←` / `→` | `h` / `l` (or `←` / `→`) | Lead stays index 0 when expanded. |
| Return to bot `Main chat` | `⌥⌘M` (or click `Main chat`) | `g o` (or `Return`) | Direct return to standing orchestrator thread from task takeover or Bot Config (omitted when `direct_chat_allowed == false`); preserves draft, scroll, and `follow` state. |
| Route / Reroute Lead message bubble | Drag onto Project / sidebar worker, or `m` | `m` (focused bubble) | Reroutes a Lead `Main chat` message bubble / receipt to a Project or worker bot (`command_id` idempotent); zero effect on unauthorized targets. |
| Open Bot Config / Inspection | Header gear / `⌥⌘,` | `C` | Opens full per-bot config (`soul.md`, Vault/doc/glossary scopes, `OOS-28` overrides, limits, delegation, schedules) over Synapse. |
| Reorder Focused Row | `⌥↑` / `⌥↓` | `J` / `K` | Suppressed in editors/IME; sends `expected_layout_revision`. |

### 6.5 Worked Viewport Layouts (Unified Viewport Worked Example)

All layouts below render the **exact same state** from Section 2.3 (`Work`, `ws: oos`, `[AC] Acme Core`, expanded `Soma Core` with `clara` lead first — zero personal worker slots, `kit` worker with `max_waiting = 5`, `max_in_progress = 3`, `vex` no-direct-chat worker, and standalone `dr-eggbot` on `acme-nas`).

**Breakpoint Width Summary Including Dividers (`OOS-49`):**

| Viewport | Mode 1 (Worker Chat) | Mode 2 / 3b (Master-Detail) | Mode 3a (Lead Chat + Project Sets / Kanban) |
| --- | --- | --- | --- |
| Desktop `1440×900` | `232+1+846+1+360 = 1440` | `232+1+360+1+846 = 1440` | `232+1+603+1+603 = 1440` (50/50 split; `280 pt` lanes + `12 pt` gaps, horizontal scroll) |
| Desktop `1280 pt` | `232+1+686+1+360 = 1280` | `232+1+360+1+686 = 1280` | `232+1+523+1+523 = 1280` (50/50 split; `280 pt` lanes + `12 pt` gaps, horizontal scroll) |
| Desktop `1014 pt` | `232+1+420+1+360 = 1014` | `232+1+360+1+420 = 1014` | `232+1+420+1+360 = 1014` (compact rail; select/expand promotes Kanban to primary canvas) |
| Desktop `653 pt` | `232+1+420 = 653` stack | `232+1+420 = 653` stack | `232+1+420 = 653` stack (in-place switch/promote) |
| Desktop `652 pt` | full `652` + overlay drawer | full `652` + overlay drawer | full `652` + overlay drawer |
| TUI `120×36` | `22+1+54+1+42 = 120` (cols `23`, `78`) | `22+1+54+1+42 = 120` (cols `23`, `78`, list → detail) | `22+1+54+1+42 = 120` (cols `23`, `78`, compact status groups) |
| TUI `80×24` / `60×16` | full `80` / `60` stack | full `80` / `60` stack | full `80` / `60` stack |

#### Desktop `1014 pt` (3-pane docked — Mode 1 Worker `kit`)

Math: `232` (sidebar) + `1` + `420` (main) + `1` + `360` (auxiliary/inspector) = `1014 pt`.

```text
+-----------------------+---+----------------------------------------+---+----------------------------------+
| [o o o] [◧]  [Inbox2] |   | [AC] Acme Core · soma-local · kit      |   | Assigned tasks: kit [worker]     |
| Fav: [clara][eggbot]  |   | Main Pane (420 pt)                     |   | Auxiliary Panel (360 pt)         |
|      [local][acme-nas]|   |----------------------------------------|   |----------------------------------|
|-----------------------|   | > Thread with kit (Work / oos)         |   | Waiting (1/5)                    |
| soma-local (Panel)    |   |   Active schedules: 1 (daily triage)   |   |  [Approval: promote note       ] |
|   ▾ Soma Core ⌄       |   |   kit:   Ready for Acme Core tasks.    |   |  [             +               ] |
|     ☆ clara           |   |   You:   Start OOS-4 spec update.      |   |  [             +               ] |
|     kit      △1  [1]  |   |                                        |   |  [             +               ] |
|     vex      △1  [0]  |   | [Draft: preserved per profile_id]      |   |  [             +               ] |
| acme-nas   (Panel)    |   |                                        |   |----------------------------------|
|   dr-eggbot      [0]  |   |                                        |   | In progress (1/3)                |
|                       |   |                                        |   |  [OOS-4  native design spec    ] |
|                       |   |                                        |   |  [             +               ] |
|                       |   |                                        |   |  [             +               ] |
|                       |   |                                        |   |----------------------------------|
|-----------------------|   |                                        |   | Up next (1)                      |
| Spaces:  ○  ☆  |  △   |   |                                        |   |  [OOS-40 desktop sidebar       ] |
+-----------------------+---+----------------------------------------+---+----------------------------------+
```

*(Windows/Linux puts `[◧] [...]` overflow menu on the left and `- □ ×` window controls on the right; Settings lives in the platform menu / `...` / `⌘,`. Worker `kit` has `max_waiting = 5` (1 occupied → 4 `[ + ]` boxes) and `max_in_progress = 3` (1 occupied → 2 `[ + ]` boxes); lead `clara` carries zero personal execution slots.)*

#### Desktop `653 pt` (2-pane docked — Mode 1 Worker `kit`)

Math: `232` (sidebar) + `1` + `420` (main, in-place detail) = `653 pt`.

```text
+-----------------------+---+----------------------------------------+
| [o o o] [◧]  [Inbox2] |   | < Back  [AC] Acme Core · kit [worker]  |
| Fav: [clara][eggbot]  |   | In-Place Main / Detail (420 pt)        |
|      [local][acme-nas]|   |----------------------------------------|
|-----------------------|   | Profile: Work   ws: oos (⇧⌘W switch)   |
| soma-local (Panel)    |   | Active schedules: 1 (daily triage)     |
|   ▾ Soma Core ⌄       |   |----------------------------------------|
|     ☆ clara           |   | Assigned tasks:                        |
|     kit      △1  [1]  |   |   Waiting (1/5): 4 [ + ] slots         |
|     vex      △1  [0]  |   |   In progress (1/3): OOS-4, [ + ] [ + ]|
| acme-nas   (Panel)    |   |   Up next (1): OOS-40                  |
|   dr-eggbot      [0]  |   |----------------------------------------|
|-----------------------|   | kit: Ready for Acme Core tasks.        |
| Spaces:  ○  ☆  |  △   |   | [Composer — draft keyed w/ profile_id] |
+-----------------------+---+----------------------------------------+
```

#### Desktop `652 pt` (1-pane overlay drawer — Mode 1 Worker `kit`)

Below `653 pt` (`232 + 1 + 420`), the `232 pt` sidebar collapses into an overlay drawer toggled via `⌘B` or toolbar button.

```text
+--------------------------------------------------------------------+
| [◧ Sidebar] [Inbox(2)]  Work / oos · kit [worker]           [⌘K]   |
|--------------------------------------------------------------------|
| Main Pane (full 652 pt; drawer overlays when ⌘B pressed)           |
|   Profile: Work  ws: oos (⇧⌘W)  Space: [AC] Acme Core              |
|   Assigned: Wait(1/5: 4 [ + ]) · InProg(1/3: 2 [ + ]) · UpNext(1)  |
|   kit: Ready for Acme Core tasks.                                  |
|   [Composer — draft keyed w/ profile_id]                           |
+--------------------------------------------------------------------+
```

#### TUI `120 × 36` (3-pane wide — Mode 1 Worker `kit`)

Header, divider, and key bar are exact **120** display columns with dividers at columns **23** and **78** (1-based: `[22, 54, 42]`, `22 + 1 + 54 + 1 + 42 = 120`).

```text
Work / oos   [Inbox:2]| soma-local > kit [worker]                    [BROWSE]| Assigned tasks  kit                 [AUX]
----------------------+------------------------------------------------------+------------------------------------------
Fav: clara@local      | Thread: kit  (Work / oos / [AC] Acme Core)           | Waiting (1/5)
     eggbot@acme-nas  | Active schedules: 1 (daily triage)                   |  [Approval] promote note
----------------------|                                                      |  [ + ] Assign/drop waiting task
soma-local (Panel)    | kit: Ready for Acme Core tasks.                      |  [ + ] Assign/drop waiting task
v Soma Core (fold)    |                                                      |  [ + ] Assign/drop waiting task
  ☆ clara [lead]      | [Peers: acme-nas ONLINE via soma-local]              |  [ + ] Assign/drop waiting task
>*kit         W:1 R:1 |                                                      | In progress (1/3)
    vex       W:1 R:0 | Tasks / Projects / Autopilot / Docs via Node Panel   |  [OOS-4] native design spec
acme-nas (Panel)      |                                                      |  [ + ] Assign or drop task
  dr-eggbot   W:0 R:0 |                                                      |  [ + ] Assign or drop task
Spaces: o * | ^       |                                                      | Up next (1): [OOS-40] Desktop sidebar
:cmd  Tab:pane  g:nav  g w:ws  g i:inbox  m:move  A:assign-proj  i:aux  ?:help  q:quit                 [BROWSE|Work|oos]
```

#### TUI `80 × 24` (1-pane stack + switcher — Mode 1 Worker `kit`)

Exact `80`-col width; pressing `g` opens the switcher (Favorites, nodes, spaces, Inbox, workspace `g w`, Settings `g ,`); `Esc` restores focus to the exact prior row.

```text
Work / oos / [AC] Acme Core | [Inbox:2] | soma-local                    [BROWSE]
--------------------------------------------------------------------------------
Fav: clara@local | eggbot@acme-nas   (Profile: Work)
soma-local (Panel):  v Soma Core (fold) -> *clara [lead], kit W:1 R:1, vex W:1
>*kit [worker]  - Wait(1/5: 4 [ + ]) | InProg(1/3: 2 [ + ]) | Up next(1: OOS-40)
acme-nas (Panel):    dr-eggbot W:0 R:0 [ONLINE]
--------------------------------------------------------------------------------
Spaces: o * | ^   (| separates Profiles)
:cmd  g:nav  g w:ws  g i:inbox  m:move  A:assign  h/l:fold  ?:help  [80x24|Work]
```

---

## 7. Security Considerations

1. **Cross-Profile isolation:** `ProfileVaultCeiling(P, v)` strictly narrows `actor ∩ delegator` access. Unscoped or cross-Profile requests fail closed (`forbidden` / `not_found`) and never leak names, IDs, counts, or drafts across Profiles.
2. **Local-human gate for execution settings:** Modifying `harness`, `provider`, or `providers` on either a bot (`set_bot_harness_config`) or a Profile (`create_profile` / `update_profile`) requires `LocalUnixOwner` + `Operator` + authenticated local human identity + `circle:owner` (or direct `approve` on the target bot). Remote human owners fail closed with `forbidden`.
3. **No privilege escalation through layout/persona rights:** `profile_layout:write` is disjoint from `bot_harness_overrides`. Bots with layout permissions cannot alter `harness`, `provider`, `allowed_hosts`, `allowed_vaults`, `vault_ceiling`, or rebind a bot's `profile_id`.
4. **Secret redaction:** `ProviderOverrideSummary` exposes sorted `env_keys` only — never raw secret values — across Synapse responses, events, client UIs, and audit logs.
5. **Revocation completeness:** `ResyncFrame { reason: "visibility_revoked" }` increments `client_fence_epoch`, discards delayed pre-revocation replies, and purges cached host-qualified bots, Space placements, recall hits, and open drafts referencing revoked entities.
6. **Auditability:** All allowed and denied mutations under `"profiles_spaces"` record actor, delegator chain, `profile_id`, `target_host_id`, `command_id`, `layout_revision`, and outcome in the hash-chained audit log.

---

## 8. Conformance & Verification Matrix

Future implementation PRs for `"profiles_spaces"` MUST verify each requirement below before removing the `UnsupportedCapability` guard:

| ID | Invariant / Behavior | Required Verification |
| --- | --- | --- |
| `PS-01` | Profile scope narrowing (`ProfileVaultCeiling`) | Unit + integration test proving `actor ∩ delegator ∩ ProfileVaultCeiling` never widens Vaults, recall, or terminology hits. |
| `PS-02` | Space grants zero access | Test placing a bot and peer host in a Space without Circle/Vault grants; verify calls fail closed (`forbidden` / `not_found`). |
| `PS-03` | `profile_layout:write` vs. binding/execution settings | Confirm a Chief bot with `profile_layout:write` **can** update safe Profile display fields (`display_name`, `cue`, `accent_token`), **cannot** mutate `slug`/`allowed_hosts`/`allowed_vaults`/`vault_ceiling`/`harness`/`provider`/`env` or rebind `profile_id`, and a **remote** human `circle:owner` is denied `create_profile`/`update_profile` execution-setting changes. |
| `PS-04` | Redacted `env_keys` & local-human gate (`OOS-28`) | Verify Synapse §8.1 rejects non-local or bot callers and never emits raw `env` values in responses, events, or audit logs. |
| `PS-05` | Host-qualified bot edit → second client refresh | End-to-end test tracing `place_bot` (`target_host_id`, `bot_id`, `command_id`, `expected_layout_revision`) → sparse `EventEnvelope` (`previous`, `sequence`, `catalog_updated`) → TUI/Desktop refresh without disturbing local bot with same UUID, focus, or drafts. |
| `PS-06` | Revocation fence, revalidate unlisted targets & selective purge | Emit the identical `ResyncFrame { reason: "visibility_revoked" }` for (a) `dr-eggbot` revoked with an authorized exact-resolved private chat open, (b) `dr-eggbot` and the private chat both revoked, and (c) `clara` revoked. Verify immediate hide + send suspension, delayed reply discard, `after: null` resnapshot, exact revalidation before purging unlisted targets (preserving the authorized private draft in (a), purging both in (b), keeping unresolved targets hidden & suspended), and focus recovery to next sibling / previous sibling / Space heading. |
| `PS-07` | Workspace switching under Profile | Test switching `oos` → `infra` on `soma-local` via `⇧⌘W` / `g w`; verify `workspaces_by_host` updates while `profile_id` and `space_id` remain unchanged. |
| `PS-08` | Breakpoints & non-color cues | Desktop captures at `1014`, `653`, and `652 pt` (light/dark, VoiceOver) and TUI PTY captures at `120×36` (dividers at cols 23 & 78) and `80×24` (`NO_COLOR=1`, ASCII mode) — runtime captures delivered in `OOS-40`. |
| `PS-09` | Favorites isolation & stale purge | Pin bot from peer node in `Work`; confirm tile shows `Bot` + `node`, zero bleed into `Personal`, and non-bot IDs rejected. Trigger `VisibilityRevoked` and Profile switch; verify stale Favorite tiles and `△`/`[n]` counts purge immediately. |
| `PS-10` | Layout rights grant no dispatch authority | Attempt `assign_task_to_slot` and `assign_project_to_bot_or_team` with only `profile_layout:write`; confirm `forbidden` denial and zero unintended task/project dispatch. |
| `PS-11` | Auxiliary Panel concurrency slots & Node Panel | Verify `get_node_panel` returns bots grid, Tasks + Projects + Autopilot, Documents/Vaults incl. glossaries (and active schedules on bot open). At limit `3` with `1` occupied, verify `2` `[ + ]` slots; test full (`0` boxes), unlimited (`None`), and stale capacity race where `capacity_revision` tracks limit *config* only (not live occupancy) and `somad` decides per target section: dropping a blocked task into `target_section: "waiting"` at `4/5` waiting & `1/3` running yields `5/5` waiting & `1/3` running; if Client B fills slot 5 concurrently while Client A submits the same `expected_capacity_revision`, Client A receives `outcome: "queued_slot_full"` (not `revision_conflict`) and queues **exactly one** task in `Up next` with no run even with `2` running slots free. Changing `max_waiting`/`max_in_progress` advances `capacity_revision` and triggers `revision_conflict` on stale callers. |
| `PS-12` | Bot-only `Main chat` lookup, queued-to-run routing & `selection_generation` fencing | Verify fresh open from a Favorite (no `thread_id`, session outside first 500 `list_sessions` entries) resolves `main_thread_binding` and subscribes without starting work. Verify leaving queued `OOS-40` (`task_id == issue_id`, `run_id: null`) open when `somad` emits `active_run_id` attaches the live run log stream automatically and discards prior-run events on retry. Key log buffering, deduplication, and gap detection by dense **`(run_id, run_seq)`** separately from the sparse event-envelope replay cursor `sequence` (e.g., envelope `sequence` `[1, 2]` with `run_seq` `[1, 4]` MUST detect and display 2 unavailable lines for `run_seq` `2–3`, matching `crates/soma-client/tests/integration.rs`). Verify switching `chat (gen 1) → task (gen 2, cancelled before send) → chat (gen 3)` drops a delayed `gen 1` event echoed by the server. |
| `PS-13` | Inspector cost `unreported` vs. `$0.00` | Verify `cost_status: "unreported"` (`amount_micros: null`) renders as unavailable/provider-unreported rather than `$0.00`, while `cost_status: "reported"` with `amount_micros: 0` renders `$0.00`. |
| `PS-14` | Delegation graph dual-filter & revocation purge | Verify `can_talk_to` intersects bot rights with viewer visibility, `delegated_by` includes only visible active OBO/lead delegators, private identities and hidden counts are absent, and `ResyncFrame { reason: "visibility_revoked" }` immediately hides stale rows, revalidates under `client_fence_epoch`, and selectively purges drafts only for confirmed-revoked targets. |
| `PS-15` | Per-bot full config over Synapse, capability split & XDG persistence | Verify `get_bot_config` / `update_bot_config` (`"profiles_spaces"`) reads/writes `soul.md` (optimistic revision), memory/Vault scopes, docs/mounts/glossaries, delegation permissions, concurrency limits (owner/admin gate), and active schedules, persisting to committable XDG files; `profile_layout:write` alone fails closed with `forbidden`. Verify the Harness / Provider Overrides section delegates exclusively to shipped `get_bot_harness_config` / `set_bot_harness_config` (`"bot_harness_overrides"`, Synapse §8.1 local-human gate & redacted `env_keys`), and renders unavailable when `"bot_harness_overrides"` is absent even if `"profiles_spaces"` is negotiated. |
| `PS-16` | Four `(bot_role, direct_chat_allowed)` combinations & server-side denial | Exercise `("worker", true)` (`kit`), `("worker", false)` (`vex`), `("lead", true)` (`clara`), and `("lead", false)` (`ops-lead`). Verify `direct_chat_allowed == false` omits `Main chat`, lookup, composer, and `⌥⌘M`/`g o`, lands focus on the task/assignment list with detail on the right, never starts work on selection, and fails closed with `ErrorFrame { code: "forbidden", retryable: false }` when `main_thread` is requested directly over Synapse. |
| `PS-17` | Team Lead zero execution slots, viewer-scoped `squad_intake` write contract & `list_team_assignments` | Verify `bot_role == "lead"` exposes zero personal worker execution slots (`In progress` `[ + ]` omitted). Open `ops-lead` with zero chats or prior receipts: verify `list_team_assignments` (keyed by `(profile_id, target_host_id, squad_id)`, no `lead_bot_id` required) returns `squad_intake_revision: 0`, first task drop uses `assign_task_to_slot` with `target_section: "squad_intake"` and `expected_intake_revision: 0` (`0 → 1`, zero personal slot or run created), concurrent stale visible drop returns `revision_conflict` requiring refresh, and duplicate `command_id` returns the original receipt. **Hidden-project isolation:** with viewers A and B sharing revision `0`, accept one intake for a project visible only to A — verify A advances to `1` while B's unchanged empty list stays at `0` and B's drop at `0` does **not** conflict. **Hidden lead (`visible_lead_bot_id: null`, catalog case 6):** verify an authorized project drop (`A`) targets `squad_id`, fetches `squad_intake_revision`, and handles first drop and conflict refresh without requiring or leaking `lead_bot_id`. Verify personal `"waiting"`/`"in_progress"` targets on a Lead and `"squad_intake"` on a worker both fail closed with `malformed`. **Mode 3a (`clara`, `direct_chat_allowed == true`):** verify compact rail at `360 pt`, 50/50 Kanban split at `>= 1280 pt` (`232+1+603+1+603` at `1440`, `232+1+523+1+523` at `1280`, `280 pt` lanes + `12 pt` gaps, horizontal scroll), and promoted board at `< 1280 pt`. **Mode 3b (`ops-lead`, `direct_chat_allowed == false`):** verify master-detail list → detail layout (`1440`: `232+1+360+1+846`; `1280`: `232+1+360+1+686`; `1014`: `232+1+360+1+420`; TUI `120×36`: `22+1+54+1+42` dividers at `23` and `78`). |
| `PS-18` | Hidden `InternalRoutingThread`, `pending_project` intake, `intake_policy`, receipt inspection & idempotent reroute | Verify ambiguous input (`"maybe revisit this"`) with no project selected/inferred stores a WAL-backed `pending_project` receipt (`internal_thread_id: null`, `project_id: null`, `intake_policy_applied: "triage_only"`) without loading any project Vault/recall/glossary/prompt context. Verify manual route (`reroute_routing_receipt` with `expected_routing_revision` and `command_id`) atomically binds one WAL-backed `SessionKind::InternalRoutingThread` hidden from default `list_sessions` and isolated by `(profile_id, project_id)` honoring `ProfileVaultCeiling`. Verify `intake_policy` precedence (`project > lead > "triage_only"`), `"auto_dispatch"` allowed only for clear authorized work, stale `expected_routing_revision` returning `revision_conflict`, and duplicate `command_id` replay producing zero duplicate binding or dispatch. |
| `PS-19` | `VisibilityRevoked` mid-flight receipt request fencing | Trigger `ResyncFrame { reason: "visibility_revoked" }` while a `RoutingReceipt` inspection or `list_team_assignments` request is outstanding. Verify `client_fence_epoch` bumps, delayed reply is dropped, receipts and assignments hide immediately, revalidation completes before redisplay, and zero unauthorized project names, IDs, or hidden counts leak. |
| `PS-20` | Two-phase Team Lead harness/model selection (`OOS-28` extension) | Verify resolution precedence `Global → Profile → Per-bot (Lead Main chat) → Lead internal-thread default → Per-(profile_id, lead_bot_id, project_id) internal-thread override` (one `InternalRoutingThread` per `(profile_id, lead_bot_id, project_id)`). Persist overrides under `[profiles.<profile_slug>.bots.<lead_slug>.internal_routing_projects.<project_slug>]` so two Leads in the same project (`clara` = `opus`, `ops-lead` = `haiku` on `acme-core`) never overwrite each other across reload; editing or clearing `clara`'s override leaves `ops-lead`'s override, `Main chat` (`Antigravity`), and other projects untouched. Verify `set_bot_harness_config` writes, reads, and clears `model` (`model: "opus"` → `"haiku"` while keeping `harness = "claude_code"`, `model: null`, `clear_override: true`) and exposes `effective_model` on `BotHarnessConfigView`. Verify `"bot_harness_overrides"` enforces Synapse §8.1 local-human gate (layout-only `profile_layout:write` and remote owners denied with `forbidden`), persists to XDG TOML, and returns write-only `env_keys` redaction. |
