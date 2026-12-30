# Profiles, Spaces, Team-Folder Sidebar, and Bot-Configurable Layout Specification

| Field | Value |
| --- | --- |
| **Spec ID** | `SOMA-SPEC-PROFILES-SPACES` |
| **Version** | `0.1.0` |
| **Status** | Draft (Living Specification — Proposed Wire Extensions Not Yet Shipped) |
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
  - [3.2 Reuse of `[profiles.<slug>]` and Execution-Privilege Boundary](#32-reuse-of-profiles-and-execution-privilege-boundary)
- [4. Canonical Glass-Box XDG Storage (`ADR-0009`)](#4-canonical-glass-box-xdg-storage-adr-0009)
- [5. Synapse Wire Contract (Proposed Extension `"profiles_spaces"`)](#5-synapse-wire-contract-proposed-extension-profiles_spaces)
  - [5.1 Shipped vs. Proposed Operations](#51-shipped-vs-proposed-operations)
  - [5.2 Authorization, Audit, Concurrency, and Reconnect](#52-authorization-audit-concurrency-and-reconnect)
  - [5.3 Proposed Wire Traces (Unified Worked Example)](#53-proposed-wire-traces-unified-worked-example)
    - [Trace A: Authorized Chief Bot Edit → Second Client Refresh](#trace-a-authorized-chief-bot-edit--second-client-refresh)
    - [Trace B: Denied Cross-Profile Request](#trace-b-denied-cross-profile-request)
    - [Trace C: Revocation Clearing Stale Results](#trace-c-revocation-clearing-stale-results)
- [6. Sidebar UX & Interaction Contract (Desktop & TUI)](#6-sidebar-ux--interaction-contract-desktop--tui)
  - [6.1 Reconciled Navigation Order](#61-reconciled-navigation-order)
  - [6.2 Operations, Edge States, and Focus Restoration](#62-operations-edge-states-and-focus-restoration)
  - [6.3 Keyboard Navigation Table](#63-keyboard-navigation-table)
  - [6.4 Worked Viewport Layouts (Unified Worked Example)](#64-worked-viewport-layouts-unified-worked-example)
    - [Desktop `1014 pt` (3-pane docked)](#desktop-1014-pt-3-pane-docked)
    - [Desktop `653 pt` (2-pane docked)](#desktop-653-pt-2-pane-docked)
    - [Desktop `652 pt` (1-pane overlay drawer)](#desktop-652-pt-1-pane-overlay-drawer)
    - [TUI `120 × 36` (3-pane wide)](#tui-120--36-3-pane-wide)
    - [TUI `80 × 24` (1-pane stack + switcher)](#tui-80--24-1-pane-stack--switcher)
- [7. Security Considerations](#7-security-considerations)
- [8. Conformance & Verification Matrix](#8-conformance--verification-matrix)

---

## Requirements Notation

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"NOT RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

Wire payloads marked **`PROPOSED`** are additive Synapse v0.1+ contracts not yet implemented in `crates/synapse` or `crates/somad`. Until implemented and negotiated via `profiles_spaces`, daemons MUST fail closed with `ErrorCode::UnsupportedCapability`.

---

## 1. Reference Study: Arc and Ardia

### 1.1 Observed Arc & Ardia Patterns

| Dimension | Arc Browser (The Browser Company) | Ardia Browser (open-source macOS Chromium, `ardia.dev`) |
| --- | --- | --- |
| **Profile vs. Space relationship** | Separates **Profile** (isolated cookies, logins, history, extensions) from **Space** (sidebar tab group). A Space is assigned to a Profile; multiple Spaces MAY share one Profile. | Maps each imported Arc Space directly to an independent **Ardia Profile** so every Space holds isolated cookies, history, extensions, and logins. |
| **Sidebar switching** | Vertical sidebar with Space switcher pills/icons, horizontal trackpad swipe, and keyboard cycling (`Ctrl+Tab` / `Cmd+Option+Left/Right`, `Cmd+S` toggle sidebar). | Vertical sidebar preserving Arc's pinned rows, Favorites, nested folders, and split views across independent Profiles. |
| **Visual identity** | Per-Space name, custom icon/monogram, and color/gradient theme. | Preserves imported Space name, icon, color, and gradient theme per Profile. |
| **Isolation & routing** | Cookies/credentials isolated at Profile boundary; *Air Traffic Control* routes matching URLs to the right Space/Profile. | Strict Chromium Profile isolation per Space; imports Air Traffic Control rules in order to route links to matching Profiles. |
| **Keyboard & quick jump** | `Cmd+T` Command Bar for jumping across tabs, Spaces, and actions; user-remappable shortcuts. | Preserves Arc-style vertical workflow and exposes a CLI (`ardia`) so external coding agents can operate the active logged-in session without built-in AI chat. |
| **Folders & hierarchy** | Collapsible pinned tab folders inside each Space alongside ungrouped pinned and Today tabs. | Imports nested pinned folder hierarchies and Favorites alongside standalone rows. |

### 1.2 Patterns Soma Adopts, Adapts, and Rejects

| Pattern | Soma Decision | Rationale |
| --- | --- | --- |
| **Profile = isolation boundary** | **Adopt** | Matches Arc's Profile boundary and Ardia's strict separation, aligned directly with Soma Circles, Vault ceilings, and `OOS-28` provider defaults. |
| **Multiple Spaces per Profile** | **Adopt (Arc model)** | A user in `Work` often groups projects/teams into distinct Spaces (`Acme Core`, `Infra`) under one `Work` isolation ceiling without duplicating provider credentials or Circle grants. |
| **Server-owned state (Synapse)** | **Adapt** | Neither Arc nor Ardia exposes sidebar layout to authorized bots over an open RPC protocol. Soma stores Profiles, Spaces, and placements on `somad` so Desktop, TUI, iOS, and authorized bots share one canonical state. |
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
      ├── TeamFolder (collapsible; maps to squad_id; lead bot pinned first)
      │    ├── Lead Bot (index 0 when visible)
      │    └── Member Bots (ordered by sort_order, then stable bot_id)
      └── Standalone Bots (placement: "standalone"; clean peer rows alongside folders)
```

| Entity | Stable ID | Owner | Mutable Label | Purpose |
| --- | --- | --- | --- | --- |
| `Profile` | `profile_id: Uuid` | `somad` | `slug`, `display_name` | Isolation boundary, Vault ceiling, allowed Hosts, and `[profiles.<slug>]` provider defaults (`OOS-28`). |
| `Space` | `space_id: Uuid` | `somad` | `name`, `cue` (monogram/icon), `accent_token` | Switchable sidebar container scoped to exactly one `profile_id`. Grants **zero** authorization. |
| `TeamFolder` | `squad_id: Uuid` | `somad` | `display_name`, `collapsed_default` | Sidebar folder grouping visible members of a squad inside a Space, with `lead_bot_id` pinned at index 0. |
| `StandaloneBot` | `bot_id: Uuid` | `somad` | `display_name`, `persona` | Placement of a bot outside any `TeamFolder` inside a Space. |
| `HostRef` | `host_id: HostId` | `somad` | `display_name` | Local node (`soma@local`) or enrolled peer reached strictly via the local node ([ADR-0007](../adr/0007-apple-first-local-node-and-tailscale-networking.md)). |

1. Clients MUST key view state by `(account_id, profile_id, local_node_id, workspace_id, object_id)` and unsent composer drafts by `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)`, matching [onboarding-discovery.md](onboarding-discovery.md#51-alignment-with-oos-24-profiles--spaces).
2. A `Space` MUST belong to exactly one `profile_id`. Moving a `Space` between Profiles is disallowed; create a new Space in the target Profile instead so cached drafts and view anchors never migrate across isolation boundaries.
3. All identifiers (`profile_id`, `space_id`, `squad_id`, `bot_id`) MUST remain immutable across renames and reorders.

### 2.2 Placement vs. Membership, Ordering, and Removal Rules

1. **Placement vs. Membership:** Squad membership (`squad_members`, `lead_bot_id`) is authoritative in `somad`'s squad registry. A Space's `SpacePlacementHint` (`{ profile_id, space_id, placement: "team_folder" | "standalone", squad_id?, sort_order }`) controls **sidebar organization only** and MUST NOT add/remove Circle grants, Vault permissions, or squad membership.
2. **Default Team Folder rule:** When a visible bot belongs to a squad visible inside the active Profile/Space, it MUST default to `placement: "team_folder"` inside that squad's collapsible folder.
3. **Lead pinned first:** Inside an expanded `TeamFolder`, the squad's `lead_bot_id` (if visible to the caller) MUST render at index 0 with an explicit non-color lead indicator (`[lead]` / star glyph). If the lead bot is not visible to the caller, it is omitted **without** leaking its existence or ID (`onboarding-discovery.md` §3).
4. **Deterministic ordering:** Spaces, TeamFolders, StandaloneBots, and non-lead folder members MUST sort by `(sort_order: i32, stable_id: Uuid)` ascending.
5. **Removal rules:**
   - **Delete Space:** Removes the Space and its `SpacePlacementHint` rows only. Bots, squads, Vaults, and sessions are **never** deleted; affected bots remain reachable via `Agents & Squads` and default into the Profile's primary Space if requested.
   - **Remove Bot from Squad:** Emits `TeamMoved` (matching `onboarding-discovery.md` §3) and transitions placement to `standalone` (or removes the row from that folder).
   - **Delete last Profile:** `somad` MUST reject deletion of the last remaining Profile on a node with `ErrorCode::InvalidState` so clients always land in a valid Profile.
   - **Hide empty folders:** A `TeamFolder` with zero visible bots for the caller MUST be omitted from the serialized catalog (no existence oracle).

### 2.3 Unified Worked Example (`Work` / `Acme Core`)

Every wire trace in Section 5 and every viewport layout in Section 6 renders this **exact same canonical state**:

- **Active Profile:** `Work` (`slug = "work"`, `profile_id = 01950000-0000-7000-8000-000000000101`)
  - Secondary Profile (isolated): `Personal` (`slug = "personal"`, `profile_id = 01950000-0000-7000-8000-000000000102`)
- **Active Space:** `Acme Core` (`space_id = 01950000-0000-7000-8000-000000000201`, non-color cue `[AC]`, `accent_token = "cobalt"`, `layout_revision = 7`)
- **Local Node:** `soma@local` (`host_id = "local"`)
- **Peer reached via Local Node:** `ops-peer` (`host_id = "peer:acme-nas"`, online, routed through `soma@local`)
- **Expanded Team Folder:** `Soma Core` (`squad_id = 01950000-0000-7000-8000-000000000301`, `collapsed_default = false`)
  1. `clara` (`bot_id = 01950000-0000-7000-8000-000000000011`, **lead**, pinned first, `sort_order = 0`, `host_id = "local"`)
  2. `kit` (`bot_id = 01950000-0000-7000-8000-000000000012`, member, `sort_order = 10`, `host_id = "local"`)
  3. `vex` (`bot_id = 01950000-0000-7000-8000-000000000013`, member, `sort_order = 20`, `host_id = "local"`)
- **Standalone Bot:** `dr-eggbot` (`bot_id = 01950000-0000-7000-8000-000000000014`, `placement = "standalone"`, `sort_order = 20`, `host_id = "peer:acme-nas"`)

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

### 3.2 Reuse of `[profiles.<slug>]` and Execution-Privilege Boundary

Soma already ships `ProfileDefaultsConfig` (`[profiles.<slug>]`) in `crates/somad/src/config.rs` (`OOS-28`). This specification **reuses** its existing fields and layers proposed Profile/Space fields additively:

| Field | Status | Description |
| --- | --- | --- |
| `id` | **Shipped (`OOS-28`)** | Stable `Uuid` (`profile_id`). |
| `display_name` | **Shipped (`OOS-28`)** | Human-readable Profile label (e.g., `"Work"`). |
| `harness` | **Shipped (`OOS-28`)** | Optional default harness profile name. |
| `provider` | **Shipped (`OOS-28`)** | Optional default `ProviderOverrideConfig` (`command`, `args`, `env`). |
| `providers` | **Shipped (`OOS-28`)** | Optional per-`HarnessKind` `ProviderOverrideConfig` map. |
| `cue` / `accent_token` | **Proposed** | Optional non-color monogram/icon badge and sRGB token hint. |
| `allowed_hosts` | **Proposed** | Optional allowlist of `HostId` values reachable inside this Profile. |
| `allowed_vaults` / `vault_ceiling` | **Proposed** | Optional Vault allowlist and max `VaultPerm` set (`ProfileVaultCeiling`). |
| `spaces` | **Proposed** | Ordered `Vec<SpaceConfig>` owned by this Profile. |

Provider resolution preserves the shipped **3-layer precedence** from `OOS-28`:

1. **Global:** `[harnesses]` (`provider` / `providers.<kind>`)
2. **Profile:** `[profiles.<slug>]` (`provider` / `providers.<kind>`)
3. **Bot:** `[bots.<slug>]` (`provider` / `providers.<kind>`)

**Execution & Redaction Invariants (Synapse §8.1):**
- Calls to `get_bot_harness_config` and `set_bot_harness_config` (`bot_harness_overrides`) MUST continue to require `TransportTrust::LocalUnixOwner`, `ConnectionRole::Operator`, an authenticated local human identity, and either `circle:owner` or a direct `approve` grant on the target bot.
- Responses, events, and WAL/audit entries MUST return redacted `ProviderOverrideSummary` values containing sorted `env_keys` only — **never** raw environment variable values.
- **No escalation via layout permission:** A bot or principal holding `profile_layout:write` (or persona-editing permission) MUST NOT be permitted to modify `harness`, `provider` (`command`, `args`, `env`), `allowed_hosts`, `allowed_vaults`, `vault_ceiling`, or rebind a bot's `profile_id` to escape Profile isolation. Such attempts MUST fail closed with `ErrorCode::Forbidden` and emit a denied audit event.

---

## 4. Canonical Glass-Box XDG Storage (`ADR-0009`)

Zero Profile, Space, folder, or bot-persona state may live solely in a client plist, SQLite file, or browser storage. Canonical state lives in standard XDG TOML on `somad`:

- **Authoritative config:** `${XDG_CONFIG_HOME:-~/.config}/soma/somad.toml` (written atomically with mode `0600` when provider overrides are present).
- **Audit & ephemeral cache:** `${XDG_STATE_HOME:-~/.local/state}/soma/audit.jsonl` (hash-chained, redacted) and disposable layout indexes.

```toml
# Excerpt of ~/.config/soma/somad.toml matching Section 2.3 (Work / Acme Core)
# Fields marked PROPOSED are additive to shipped OOS-28 ProfileDefaultsConfig.

[profiles.work]
id = "01950000-0000-7000-8000-000000000101"
display_name = "Work"
harness = "claude_code"

[profiles.work.provider]
command = "/opt/bin/claude-work"
args = ["--profile", "work"]
env = { CLAUDE_CONFIG_DIR = "/Users/owner/.claude-work" }

# PROPOSED additive isolation & Space fields:
# cue = "AC"
# accent_token = "cobalt"
# allowed_hosts = ["local", "peer:acme-nas"]
# allowed_vaults = ["vault:acme-docs", "vault:soma-core"]
#
# [[profiles.work.spaces]]
# space_id = "01950000-0000-7000-8000-000000000201"
# name = "Acme Core"
# cue = "AC"
# sort_order = 0
#
# [[profiles.work.spaces.placements]]
# squad_id = "01950000-0000-7000-8000-000000000301"
# placement = "team_folder"
# collapsed_default = false
# sort_order = 10
#
# [[profiles.work.spaces.placements]]
# bot_id = "01950000-0000-7000-8000-000000000014"
# placement = "standalone"
# sort_order = 20
```

---

## 5. Synapse Wire Contract (Proposed Extension `"profiles_spaces"`)

### 5.1 Shipped vs. Proposed Operations

| Operation | Status | Capability | Notes |
| --- | --- | --- | --- |
| `get_bot_harness_config` / `set_bot_harness_config` | **Shipped (`OOS-28`)** | `bot_harness_overrides` | Synapse §8.1; local human + `circle:owner`/direct `approve`; redacted `env_keys`. |
| `list_bots`, `list_sessions`, `get_thread_history` | **Shipped** | core `somad` | Existing flat/session RPCs retained for compatibility. |
| `engram_doc_gateway` | **Shipped** | core `somad` | Dual-scope Vault docs gateway. |
| `list_profiles` / `get_profile` | **PROPOSED** | `profiles_spaces` | Returns authorized Profiles (`profile_id`, `slug`, `display_name`, `cue`, `accent_token`, `layout_revision`, allowed `host_ids`). Never exposes raw provider `env`. |
| `create_profile` / `update_profile` / `delete_profile` | **PROPOSED** | `profiles_spaces` | Human `circle:owner` only for `create_profile`, `delete_profile`, and isolation/provider changes. Rejects deleting the last Profile. |
| `list_spaces` / `create_space` / `update_space` / `reorder_spaces` / `delete_space` | **PROPOSED** | `profiles_spaces` | Scoped to one `profile_id`. Requires `profile_layout:write` on that Profile. |
| `place_bot` / `reorder_team_folder` / `update_bot_persona` | **PROPOSED** | `profiles_spaces` | Bot-callable by authorized bots (e.g., Chief bot) holding `profile_layout:write` for that Profile. Cannot mutate `harness`, `provider`, or `profile_id`. |
| `get_catalog` / `Catalog` subscription | **PROPOSED** | `profiles_spaces` / `catalog_v1` | Aligned with [onboarding-discovery.md](onboarding-discovery.md#3-authorized-bot-team--space-discovery-catalog). Binds `{ profile_id, workspaces_by_host }` into `CursorBinding`. |

### 5.2 Authorization, Audit, Concurrency, and Reconnect

1. **Permission separation:**
   - `profile_layout:write` (scoped to a single `profile_id`) allows creating/renaming/reordering Spaces, toggling `collapsed_default`, placing visible bots (`team_folder` ↔ `standalone`), reordering non-lead members, and editing non-security persona metadata (`display_name`, `avatar_cue`, `bio`).
   - `bot_harness_overrides` remains **strictly separate** and requires the Synapse §8.1 local-human conditions. A bot holding `profile_layout:write` MUST NOT call `set_bot_harness_config` or mutate `allowed_vaults` / `vault_ceiling`.
2. **Optimistic concurrency & idempotency:** Every mutation carries `command_id: Uuid` and `expected_layout_revision: u64`. Stale revisions MUST return `ErrorCode::RevisionConflict` with the current `layout_revision` so callers re-read and retry cleanly. Duplicate `command_id` retries MUST return the original receipt without duplicating writes.
3. **Audit trail:** Every successful or denied mutation MUST append a redacted entry to the hash-chained audit log recording `actor_principal`, `delegator_chain`, `profile_id`, `space_id?`, `method`, `command_id`, `layout_revision`, `outcome` (`allowed` | `denied`), and `reason_code?`. Raw `env` values MUST NEVER be logged.
4. **Reconnect & replay:** `Catalog` subscriptions carry `CursorBinding { profile_id, workspaces_by_host }` and per-host `(host_id, policy_generation)` epochs. On reconnect, clients resume from the last contiguous sequence; gaps trigger an authoritative `Catalog` snapshot resync without clearing unsent drafts.
5. **Revocation:** Removing a grant or peer emits `VisibilityRevoked` with the bumped `policy_generation`. Clients MUST immediately purge cached entities, recall hits, and draft references tied to revoked objects.

### 5.3 Proposed Wire Traces (Unified Worked Example)

> [!NOTE]
> All JSON frames below are **`PROPOSED`** additive contracts under capability `"profiles_spaces"` and are **not** yet present in `crates/synapse/schema/`.

#### Trace A: Authorized Chief Bot Edit → Second Client Refresh

`clara` (`bot:clara`, holding `profile_layout:write` scoped to `profile:work`) moves `dr-eggbot` above `Soma Core` (`sort_order: 5`) inside `Acme Core` (`layout_revision: 7 → 8`).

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
    "policy_generation": 12
  }
}
```

```json
// PROPOSED somad_server (event pushed to Client B — Soma TUI subscribed to Catalog)
{
  "frame": "event",
  "seq": 1042,
  "body": {
    "event": "CatalogUpdated",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "space_id": "01950000-0000-7000-8000-000000000201",
    "layout_revision": 8,
    "host_id": "local",
    "policy_generation": 12,
    "changed": [
      {
        "bot_id": "01950000-0000-7000-8000-000000000014",
        "placement": "standalone",
        "sort_order": 5
      }
    ]
  }
}
```

Client B (Soma TUI) applies `layout_revision: 8` in place, moving `dr-eggbot` ahead of `Soma Core` while keeping the user's current focus target and any unsent compose draft intact.

#### Trace B: Denied Cross-Profile Request

`clara` (scoped to `profile:work`) attempts to place a bot inside `profile:personal` (`01950000-0000-7000-8000-000000000102`):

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
    "bot_id": "01950000-0000-7000-8000-000000000014",
    "placement": "standalone",
    "sort_order": 1,
    "expected_layout_revision": 1
  }
}
```

```json
// PROPOSED somad_server (fail-closed response; zero Personal Space metadata leaked)
{
  "frame": "error",
  "id": 42,
  "body": {
    "code": "Forbidden",
    "message": "cross-profile layout mutation denied"
  }
}
```

A redacted audit record logs `actor = bot:clara`, `profile_id = 01950000-...-0102`, `outcome = "denied"`, `reason_code = "Forbidden"`. Where returning `Forbidden` would confirm existence of an unknown object, `somad` MAY return `NotFound` to prevent existence oracles.

#### Trace C: Revocation Clearing Stale Results

An owner revokes `profile:work`'s access to `peer:acme-nas` (which hosts `dr-eggbot`):

```json
// PROPOSED somad_server (event pushed to Desktop & TUI)
{
  "frame": "event",
  "seq": 1043,
  "body": {
    "event": "VisibilityRevoked",
    "profile_id": "01950000-0000-7000-8000-000000000101",
    "host_id": "peer:acme-nas",
    "policy_generation": 13,
    "revoked_bot_ids": ["01950000-0000-7000-8000-000000000014"],
    "revoked_vault_ids": []
  }
}
```

Both clients immediately purge cached `dr-eggbot` rows, recall hits, and any open thread/draft referencing `dr-eggbot`. If `dr-eggbot` had focus, focus moves deterministically to the next visible sibling, previous sibling, or the Space heading (`Acme Core`), and announces the removal.

---

## 6. Sidebar UX & Interaction Contract (Desktop & TUI)

### 6.1 Reconciled Navigation Order

Both [soma-clients.md](../design/soma-clients.md#61-sidebar) and [multica-carryover.md](../design/multica-carryover.md#information-architecture--navigation-tree) place **Profile → Space** cleanly at the top of the existing single `232 pt` Desktop sidebar (and `22`-col TUI sidebar / `g` switcher), preserving the exact canonical destination order below it:

```text
[Profile Switcher]       Work ▾  (soma@local · Peers: 1)
[Space Switcher]         [AC] Acme Core ▾  (1/2)
[Quick Jump  ⌘K / :]     [New Issue  c]
──────────────────────────────────────────────────────────
Team & Bots (Space)      ▾ [S] Soma Core (3)
                             ★ clara [lead]
                               kit
                               vex
                           ○ dr-eggbot  (peer:acme-nas)
──────────────────────────────────────────────────────────
Inbox            (unread)     → Tabs: Inbox · Snoozed · Archived
Approvals        (pending)    → Neutral-focus review sheet / queue
Chat             (unread)     → 1:1 sessions · Project context · Wakeups
Docs / Vaults                 → Always-accessible Mounts · Workspace Docs · Only me
Views                         → My Issues · Working · All Issues · Saved Views
Pinned Projects               → # soma  ·  # engram  ·  …
All Projects                  → Chat-first split (+ Board/List · Overview)
Agents & Squads               → Agents · Squads · Skills
Autopilot                     → Schedules & Webhooks · Issue Wakeups
Settings                      → Account · Workspace · Infrastructure
```

### 6.2 Operations, Edge States, and Focus Restoration

| Behavior | Requirement |
| --- | --- |
| **Create Profile / Space** | Available from switcher footer (`+ New Space`, `+ New Profile`) or `⌘K` / `:`. Requires non-empty name and optional non-color cue (auto-derived 2-char monogram if omitted). Opens empty state with `Add bot or team` recovery action. |
| **Switch Profile / Space** | Switches view state keyed by `(account_id, profile_id, local_node_id, workspace_id, object_id)` and restores drafts keyed with `profile_id`. Never flashes or carries over rows from the prior Profile. |
| **Reorder** | Desktop drag-and-drop and keyboard (`⌥↑` / `⌥↓` or move sheet); TUI `Shift+K` / `Shift+J` (or move action) inside Space/Sidebar focus. Sends `expected_layout_revision` and rolls back on `RevisionConflict` with inline toast/status line. |
| **Collapse / Expand Team Folder** | Clicking chevron or pressing `←`/`→` (`h`/`l` in TUI) toggles expansion. Lead bot remains pinned at index 0 whenever expanded. |
| **Focus restoration** | Switching Spaces, closing overlays, or receiving a `CatalogUpdated` event restores focus to the prior focused ID. If that item was removed or revoked (`VisibilityRevoked`), focus moves to: next visible sibling → previous visible sibling → Space heading, with accessible announcement. |
| **Long names** | Truncate with single ellipsis (`…` Unicode / `...` ASCII), preserving the non-color Space cue (`[AC]`) and lead badge (`★`/`[lead]`) intact. Never clip stable IDs in detail headers. |
| **Empty states** | *No Spaces:* `No Spaces yet — Create Space`. *Empty Space:* `No bots placed — Open Agents & Squads`. *Empty TeamFolder:* Hidden from sidebar (zero existence oracle). |
| **Offline states** | *Local Node offline:* Inline banner with last synced timestamp, read-only cached tree, and `Retry` (`soma-clients.md` §6). *Peer offline (`peer:acme-nas`):* Local items remain interactive; peer bot row (`dr-eggbot`) shows `[OFFLINE]` text marker (never color alone). |

### 6.3 Keyboard Navigation Table

| Action | Soma Desktop (GPUI) | Soma TUI (Ratatui) | Notes |
| --- | --- | --- | --- |
| Quick Jump (Profiles, Spaces, Bots) | `⌘K` | `:` | Ranked by exact ID, prefix, recency; shows Profile + provenance host before activation. |
| Next / Previous Space | `Ctrl+Tab` / `Ctrl+Shift+Tab` | `]` / `[` (browse) | Arc-inspired fast Space cycling within active Profile. |
| Jump to Space `1`–`9` | `⌥1`–`⌥9` | `1`–`9` (inside `g` switcher) | Direct jump within active Profile. |
| Open Profile Switcher | `⇧⌘P` (or click header) | `g P` | Switches isolation boundary cleanly. |
| Toggle / Focus Sidebar | `⌘B` | `g` | Collapses/expands `232 pt` sidebar; opens TUI switcher when narrow. |
| Collapse / Expand Team Folder | `←` / `→` | `h` / `l` (or `←` / `→`) | Lead stays index 0 when expanded. |
| Reorder Focused Row | `⌥↑` / `⌥↓` | `J` / `K` | Suppressed in editors/IME; sends `expected_layout_revision`. |

### 6.4 Worked Viewport Layouts (Unified Worked Example)

All five layouts below render the **exact same state** from Section 2.3 (`Work`, `[AC] Acme Core`, expanded `Soma Core` with `clara` lead first, `kit`, `vex`, standalone `dr-eggbot` on `peer:acme-nas`).

#### Desktop `1014 pt` (3-pane docked)

Math: `232` (sidebar) + `1` + `420` (main) + `1` + `360` (inspector) = `1014 pt`.

```text
+-----------------------+---+----------------------------------------+---+----------------------------------+
| Work ▾   soma@local   |   | [AC] Acme Core  ·  Soma Core           |   | Inspector: clara [lead]          |
| [AC] Acme Core ▾      |   | Main Pane (420 pt)                     |   | 360 pt                           |
|-----------------------|   |----------------------------------------|   |----------------------------------|
| ▾ [S] Soma Core (3)   |   | > Thread with clara (Work / Acme Core) |   | Profile: Work (profile:work)     |
|     ★ clara [lead]    |   |   clara: Ready to organize Acme Core.  |   | Space:   [AC] Acme Core          |
|       kit             |   |   You:   Pin dr-eggbot above team.     |   | Host:    soma@local              |
|       vex             |   |                                        |   | Peer:    ops-peer (peer:acme-nas)|
|   ○ dr-eggbot (peer)  |   | [Draft: preserved per profile_id]      |   | Harness: claude_code (Work def.) |
|-----------------------|   |                                        |   | Env keys: CLAUDE_CONFIG_DIR      |
| Inbox (2) · Approvals |   |                                        |   | (values redacted)                |
| Chat · Docs / Vaults  |   |                                        |   |                                  |
| Views · Projects      |   |                                        |   |                                  |
| Agents · Auto · Set.  |   |                                        |   |                                  |
+-----------------------+---+----------------------------------------+---+----------------------------------+
```

#### Desktop `653 pt` (2-pane docked)

Math: `232` (sidebar) + `1` + `420` (main, in-place detail) = `653 pt`.

```text
+-----------------------+---+----------------------------------------+
| Work ▾   soma@local   |   | < Back  [AC] Acme Core  ·  clara [lead]|
| [AC] Acme Core ▾      |   | In-Place Main / Detail (420 pt)        |
|-----------------------|   |----------------------------------------|
| ▾ [S] Soma Core (3)   |   | Profile: Work   Host: soma@local       |
|     ★ clara [lead]    |   | Peer:    ops-peer (peer:acme-nas)      |
|       kit             |   |----------------------------------------|
|       vex             |   | Thread (1)                             |
|   ○ dr-eggbot (peer)  |   | clara: Ready to organize Acme Core.    |
|-----------------------|   |                                        |
| Inbox (2) · Approvals |   |                                        |
| Chat · Docs / Vaults  |   | [Composer — draft keyed w/ profile_id] |
+-----------------------+---+----------------------------------------+
```

#### Desktop `652 pt` (1-pane overlay drawer)

Below `653 pt` (`232 + 1 + 420`), the `232 pt` sidebar collapses into an overlay drawer toggled via `⌘B` or toolbar button.

```text
+--------------------------------------------------------------------+
| [☰ Sidebar]  Work / [AC] Acme Core   ·   clara [lead]      [⌘K]    |
|--------------------------------------------------------------------|
| Main Pane (full 652 pt; drawer overlays when ⌘B pressed)           |
|   Profile: Work   Space: [AC] Acme Core   Peer: peer:acme-nas      |
|   clara: Ready to organize Acme Core.                              |
|   [Composer — draft keyed w/ profile_id]                           |
+--------------------------------------------------------------------+
```

#### TUI `120 × 36` (3-pane wide)

Header/divider split `[22, 54, 42]`, `22 + 1 + 54 + 1 + 42 = 120` display columns.

```text
Work / [AC] Acme Core | Soma Core > clara [lead]            [BROWSE] | clara [lead]  (local)              [INSPECT]
----------------------+----------------------------------------------+------------------------------------------
▾ [S] Soma Core (3)   | Thread: clara  (Work / [AC] Acme Core)       | Profile: Work (profile:work)
> * clara [lead]      |                                              | Space:   [AC] Acme Core (rev 7)
    kit               | clara: Ready to organize Acme Core.          | Squad:   Soma Core (lead pinned first)
    vex               |                                              | Peer:    ops-peer (via soma@local)
  o dr-eggbot (peer)  | [Peers: ops-peer ONLINE via soma@local]      | Harness: claude_code (Work default)
----------------------|                                              | Env keys: CLAUDE_CONFIG_DIR (redacted)
  Inbox          (2)  |                                              |
  Approvals      (1)  |                                              |
  Chat           (1)  |                                              |
  Docs / Vaults       |                                              |
  Views / Projects    |                                              |
  Agents & Squads     |                                              |
  Settings            |                                              |
:cmd  Tab:pane  []:space  g:nav  h/l:fold  J/K:move  i:insp  ?:help  q:quit                  [BROWSE | Work | Local]
```

#### TUI `80 × 24` (1-pane stack + switcher)

Exact `80`-col width; pressing `g` opens the Profile/Space/destination switcher overlay matching the same order.

```text
Work / [AC] Acme Core | soma@local (Peer: ops-peer)                     [BROWSE]
--------------------------------------------------------------------------------
▾ [S] Soma Core (3)
>*  clara [lead]        local   - Ready to organize Acme Core.
    kit                 local   - Builder
    vex                 local   - Adversarial reviewer
  o dr-eggbot           peer    - peer:acme-nas (via soma@local)
--------------------------------------------------------------------------------
Nav: Inbox(2) Approvals(1) Chat(1) Docs Views Projects Agents Auto Settings
:cmd  g:switch  []:space  h/l:fold  J/K:move  Enter:open  ?:help   [80x24|Local]
```

---

## 7. Security Considerations

1. **Cross-Profile isolation:** `ProfileVaultCeiling(P, v)` strictly narrows `actor ∩ delegator` access. Unscoped or cross-Profile requests fail closed (`Forbidden` / `NotFound`) and never leak names, IDs, counts, or drafts across Profiles.
2. **No privilege escalation through layout/persona rights:** `profile_layout:write` is disjoint from `bot_harness_overrides`. Bots with layout permissions cannot alter `harness`, `provider` (`command`/`args`/`env`), `allowed_hosts`, `allowed_vaults`, `vault_ceiling`, or rebind a bot's `profile_id`.
3. **Secret redaction:** `ProviderOverrideSummary` exposes sorted `env_keys` only — never raw secret values — across Synapse responses, events, client UIs, and audit logs.
4. **Revocation completeness:** `VisibilityRevoked` immediately purges cached bots, Space placements, recall hits, and open drafts referencing revoked entities across Desktop, TUI, and future iOS clients.
5. **Auditability:** All allowed and denied mutations under `"profiles_spaces"` record actor, delegator chain, `profile_id`, `command_id`, `layout_revision`, and outcome in the hash-chained audit log.

---

## 8. Conformance & Verification Matrix

Future implementation PRs for `"profiles_spaces"` MUST verify each requirement below before removing the `UnsupportedCapability` guard:

| ID | Invariant / Behavior | Required Verification |
| --- | --- | --- |
| `PS-01` | Profile scope narrowing (`ProfileVaultCeiling`) | Unit + integration test proving `actor ∩ delegator ∩ ProfileVaultCeiling` never widens Vaults, recall, or terminology hits. |
| `PS-02` | Space grants zero access | Test placing a bot and peer host in a Space without Circle/Vault grants; verify calls fail closed (`Forbidden` / `NotFound`). |
| `PS-03` | `profile_layout:write` ≠ `bot_harness_overrides` | Negative test confirming a Chief bot with `profile_layout:write` cannot invoke `set_bot_harness_config`, mutate `harness`/`provider`/`env`, or rebind `profile_id`. |
| `PS-04` | Redacted `env_keys` & local-human gate (`OOS-28`) | Verify Synapse §8.1 rejects non-local or bot callers and never emits raw `env` values in responses, events, or audit logs. |
| `PS-05` | Bot edit → second client refresh | End-to-end test tracing `place_bot` (`command_id`, `expected_layout_revision`) → `CatalogUpdated` → TUI/Desktop refresh without stealing focus or drafts. |
| `PS-06` | Revocation purge & focus restoration | Emit `VisibilityRevoked` for `peer:acme-nas` / `dr-eggbot`; verify cached rows, recall hits, and draft refs purge immediately and focus lands on next sibling / previous sibling / Space heading. |
| `PS-07` | Breakpoints & non-color cues | Desktop captures at `1014`, `653`, and `652 pt` (light/dark, VoiceOver) and TUI PTY captures at `120×36` and `80×24` (`NO_COLOR=1`, ASCII mode). |
