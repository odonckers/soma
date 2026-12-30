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
  - [3.2 Reuse of Profile Config Defaults and Execution-Privilege Boundary](#32-reuse-of-profile-config-defaults-and-execution-privilege-boundary)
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
  - [6.2 Workspace Switching Under a Profile](#62-workspace-switching-under-a-profile)
  - [6.3 Operations, Edge States, and Focus Restoration](#63-operations-edge-states-and-focus-restoration)
  - [6.4 Keyboard Navigation Table](#64-keyboard-navigation-table)
  - [6.5 Worked Viewport Layouts (Unified Worked Example)](#65-worked-viewport-layouts-unified-viewport-worked-example)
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
| `Space` | `space_id: Uuid` | `somad` | `name`, `cue` (monogram/icon), `accent_token` | Switchable sidebar container scoped to exactly one `profile_id`. Grants **zero** authorization. |
| `TeamFolder` | `(host_id: HostId, squad_id: Uuid)` | owning `somad` | `display_name`, `collapsed_default` | Sidebar folder grouping visible members of a squad inside a Space, with `lead_bot_id` pinned at index 0. |
| `StandaloneBot` | `(host_id: HostId, bot_id: Uuid)` | owning `somad` | `display_name`, `persona` | Host-qualified placement of a bot outside any `TeamFolder` inside a Space. |
| `HostRef` | `host_id: HostId` (UUID per `crates/synapse/src/ids.rs:169`) | `somad` | `daemon_name` (e.g., `soma-local`, `acme-nas`) | Local node or enrolled peer reached strictly via the local node ([ADR-0007](../adr/0007-apple-first-local-node-and-tailscale-networking.md)). |

1. **Host-qualified identity:** Every bot or squad reference crossing a host boundary MUST use `HostQualifiedId = (host_id: HostId, resource_id: Uuid)` per [onboarding-discovery.md](onboarding-discovery.md#32-host-qualified-identifiers--proposed-catalog-schema). Display labels (`daemon_name`, `ops-peer`) and event issuer (`issuer_host_id`) MUST remain separate from target identity (`target_host_id`).
2. **Valid UUID `HostId`:** `HostId` is a typed UUID wrapper (`crates/synapse/src/ids.rs:169`). Human labels like `soma-local` or `acme-nas` MUST NOT be placed in `host_id` fields on the wire.
3. **Disjoint client state keys:** Clients MUST key view state by `(account_id, profile_id, local_node_id, workspace_id, object_id)` and unsent composer drafts by `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)`, matching [onboarding-discovery.md](onboarding-discovery.md#51-alignment-with-oos-24-profiles--spaces).
4. **Immutable Profile ownership:** A `Space` MUST belong to exactly one `profile_id`. Moving a `Space` between Profiles is disallowed; create a new Space in the target Profile instead so cached drafts and view anchors never migrate across isolation boundaries.

### 2.2 Placement vs. Membership, Ordering, and Removal Rules

1. **Placement vs. Membership:** Squad membership (`squad_members`, `lead_bot_id`) is authoritative in the owning `somad`'s squad registry. A Space's `SpacePlacementHint` (`{ profile_id, space_id, target_host_id, bot_id? | squad_id?, placement: "team_folder" | "standalone", sort_order }`) controls **sidebar organization only** and MUST NOT add/remove Circle grants, Vault permissions, or squad membership.
2. **Default Team Folder rule:** When a visible bot belongs to a squad visible inside the active Profile/Space, it MUST default to `placement: "team_folder"` inside that squad's collapsible folder.
3. **Lead pinned first:** Inside an expanded `TeamFolder`, the squad's `lead_bot_id` (if visible to the caller) MUST render at index 0 with an explicit non-color lead indicator (`★` / `[lead]`). If the lead bot is not visible to the caller, it is omitted **without** leaking its existence or ID (`onboarding-discovery.md` §3).
4. **Deterministic ordering:** Spaces, TeamFolders, StandaloneBots, and non-lead folder members MUST sort by `(sort_order: i32, host_id: HostId, resource_id: Uuid)` ascending.
5. **Removal rules:**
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
  1. `clara` (`host_id = "...a001"`, `bot_id = "01950000-0000-7000-8000-000000000011"`, **lead**, pinned first, `sort_order = 0`)
  2. `kit` (`host_id = "...a001"`, `bot_id = "01950000-0000-7000-8000-000000000012"`, member, `sort_order = 10`)
  3. `vex` (`host_id = "...a001"`, `bot_id = "01950000-0000-7000-8000-000000000013"`, member, `sort_order = 20`)
- **Standalone Bot (on peer):** `dr-eggbot` (`target_host_id = "01950000-0000-7000-8000-00000000a002"`, `bot_id = "01950000-0000-7000-8000-000000000014"`, `placement = "standalone"`, `sort_order = 20`)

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

Provider resolution preserves the shipped **3-layer precedence** from `OOS-28` (`crates/somad/src/config.rs:1736–1740,1781–1787`):

1. **Global:** `[harnesses]` (`provider` / `providers.<kind>`)
2. **Profile:** `[profiles.<slug>]` (`provider` / `providers.<kind>`)
3. **Bot:** `[bots.<slug>]` (`provider` / `providers.<kind>`)

**Execution & Redaction Invariants (Synapse §8.1):**
- **Full local-human gate applies to BOTH bot AND Profile execution settings:** Creating or updating Profile execution settings (`harness`, `provider`, `providers`) via `create_profile` / `update_profile`, as well as calling `get_bot_harness_config` / `set_bot_harness_config`, MUST require `TransportTrust::LocalUnixOwner`, `ConnectionRole::Operator`, an authenticated local human identity, AND `circle:owner` (or direct `approve` grant on the target bot for bot-level RPCs).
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
| `get_bot_harness_config` / `set_bot_harness_config` | **Shipped (`OOS-28`)** | `bot_harness_overrides` | Synapse §8.1: `LocalUnixOwner` + `Operator` + local human + `circle:owner`/direct `approve`; redacted `env_keys`. |
| `list_bots`, `list_sessions`, `get_thread_history` | **Shipped** | core `somad` | Existing flat/session RPCs retained for compatibility. |
| `engram_doc_gateway` | **Shipped** | core `somad` | Dual-scope Vault docs gateway. |
| `list_profiles` / `get_profile` | **PROPOSED** | `profiles_spaces` | Returns authorized Profiles (`profile_id`, `slug`, `display_name`, `cue`, `accent_token`, `layout_revision`, allowed UUID `host_ids`). Never exposes raw provider `env`. |
| `create_profile` / `delete_profile` | **PROPOSED** | `profiles_spaces` | Human `circle:owner` only. Rejects deleting the last Profile. Setting `harness`, `provider`, or `providers` on creation MUST additionally satisfy the full Synapse §8.1 local-human gate (`LocalUnixOwner` + `Operator` + local human); remote human owners fail closed with `forbidden`. |
| `update_profile` | **PROPOSED** | `profiles_spaces` | **Safe display fields** (`display_name`, `cue`, `accent_token`): `profile_layout:write` on that `profile_id` (callable by authorized bots, e.g., Chief bot). **Binding/isolation fields** (`slug`, `allowed_hosts`, `allowed_vaults`, `vault_ceiling`): human `circle:owner` only. **Execution settings** (`harness`, `provider`, `providers`): full Synapse §8.1 local-human gate (`LocalUnixOwner` + `Operator` + local human + `circle:owner`); remote human owners and `profile_layout:write` bots fail closed with `forbidden`. |
| `list_spaces` / `create_space` / `update_space` / `reorder_spaces` / `delete_space` | **PROPOSED** | `profiles_spaces` | Scoped to one `profile_id`. Requires `profile_layout:write` on that Profile. |
| `place_bot` / `reorder_team_folder` / `update_bot_persona` | **PROPOSED** | `profiles_spaces` | Accepts host-qualified `(target_host_id: HostId, bot_id \| squad_id)`. Callable by authorized bots (e.g., Chief bot) holding `profile_layout:write`. Cannot mutate `harness`, `provider`, or `profile_id`. |
| `get_catalog` / `Catalog` subscription | **PROPOSED** | `profiles_spaces` / `catalog_v1` | Aligned with [onboarding-discovery.md](onboarding-discovery.md#3-authorized-bot-team--space-discovery-catalog). Binds `{ profile_id, workspaces_by_host }` into `CursorBinding`. |

### 5.2 Authorization, Audit, Concurrency, and Reconnect

1. **Permission separation:**
   - `profile_layout:write` (scoped to a single `profile_id`) allows updating **safe Profile display metadata** (`display_name`, `cue`, `accent_token` via `update_profile`), creating/renaming/reordering Spaces, toggling `collapsed_default`, placing visible host-qualified bots (`team_folder` ↔ `standalone`), reordering non-lead members, and editing non-security persona metadata (`display_name`, `avatar_cue`, `bio`).
   - Profile binding/isolation fields (`slug`, `allowed_hosts`, `allowed_vaults`, `vault_ceiling`, `create_profile`, `delete_profile`) require human `circle:owner` and fail closed with `forbidden` for `profile_layout:write` bots.
   - `bot_harness_overrides` AND Profile execution-setting mutations (`harness`, `provider`, `providers`) remain **strictly separate** and require the full Synapse §8.1 local-human gate (`LocalUnixOwner` + `Operator` + authenticated local human + `circle:owner`, with direct bot `approve` applying **only** to bot-level RPCs). A bot holding `profile_layout:write` or a remote human owner MUST NOT mutate execution settings.
2. **Optimistic concurrency & idempotency:** Every mutation carries `command_id: Uuid` and `expected_layout_revision: u64`. Stale revisions MUST return `ErrorFrame { code: "revision_conflict", retryable: false }` so callers re-read and retry cleanly. Duplicate `command_id` retries MUST return the original receipt without duplicating writes.
3. **Audit trail:** Every successful or denied mutation MUST append a redacted entry to the hash-chained audit log recording `actor_principal`, `delegator_chain`, `profile_id`, `space_id?`, `target_host_id?`, `method`, `command_id`, `layout_revision`, `outcome` (`allowed` | `denied`), and `reason_code?`. Raw `env` values MUST NEVER be logged.
4. **Envelope conformance:**
   - Sparse events MUST use `EventEnvelope<T>` (`crates/synapse/src/envelopes.rs:41–50`): `{ subscription_id, previous, sequence, body }`.
   - Errors MUST use top-level `ErrorFrame` (`crates/synapse/src/error.rs:181–190`): `{ id, code, message, retryable }` with lowercase snake_case `code` (`"forbidden"`, `"not_found"`, `"revision_conflict"`).
   - Revocation resyncs MUST use `ResyncFrame` (`crates/synapse/src/envelopes.rs:53–61`): `{ subscription_id, reason: "visibility_revoked", high_water }`.
5. **Client fencing & revocation (`onboarding-discovery.md` §6.1):** Because `ResyncFrame { subscription_id, reason: "visibility_revoked", high_water }` carries **no** per-entity revocation list, and because authorized **private** bots are omitted from `Catalog` (`authorization.md:137`, `onboarding-discovery.md:305`), clients follow the unified 5-step sequence: (1) bump `client_fence_epoch` (never client-side `policy_generation += 1`) and drop stale replies; (2) cancel in-flight ops, **immediately hide** unverified views/caches, clear cursors, and **suspend sends** without speculatively deleting drafts; (3) re-subscribe `Catalog` with `after: null`; (4) **revalidate** any unlisted quarantined target (such as an exact-resolved private chat) under the current `profile_id` and `client_fence_epoch` via exact resolve / resource permission check; (5) selectively purge drafts/queued writes **only** for confirmed-revoked targets (keeping unresolved ones hidden & suspended), preserve authorized drafts, and restore focus.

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

---

## 6. Sidebar UX & Interaction Contract (Desktop & TUI)

### 6.1 Reconciled Navigation Order

Both [soma-clients.md](../design/soma-clients.md#61-sidebar) and [multica-carryover.md](../design/multica-carryover.md#information-architecture--navigation-tree) place **Profile → Workspace → Space** cleanly at the top of the existing single `232 pt` Desktop sidebar (and `22`-col TUI sidebar / `g` switcher), preserving the exact canonical destination order below it:

```text
[Profile Switcher]           Work ▾  (soma-local · Peers: 1)
[Workspace Switcher]         ws: oos ▾  (2 local: oos · infra)
[Space Switcher]             [AC] Acme Core ▾  (1/2)
[Quick Jump  ⌘K / :]         [New Issue  c]
──────────────────────────────────────────────────────────
Team & Bots (Space)          ▾ [S] Soma Core (3)
                                 ★ clara [lead]
                                   kit
                                   vex
                               ○ dr-eggbot  (acme-nas)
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
| **Collapse / Expand Team Folder** | Clicking chevron or pressing `←`/`→` (`h`/`l` in TUI) toggles expansion. Lead bot remains pinned at index 0 whenever expanded. |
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
| Open Profile Switcher | `⇧⌘P` (or click header) | `g P` | Switches isolation boundary cleanly. |
| Toggle / Focus Sidebar | `⌘B` | `g` | Collapses/expands `232 pt` sidebar; opens TUI switcher when narrow. |
| Collapse / Expand Team Folder | `←` / `→` | `h` / `l` (or `←` / `→`) | Lead stays index 0 when expanded. |
| Reorder Focused Row | `⌥↑` / `⌥↓` | `J` / `K` | Suppressed in editors/IME; sends `expected_layout_revision`. |

### 6.5 Worked Viewport Layouts (Unified Viewport Worked Example)

All five layouts below render the **exact same state** from Section 2.3 (`Work`, `ws: oos`, `[AC] Acme Core`, expanded `Soma Core` with `clara` lead first, `kit`, `vex`, standalone `dr-eggbot` on `acme-nas`).

#### Desktop `1014 pt` (3-pane docked)

Math: `232` (sidebar) + `1` + `420` (main) + `1` + `360` (inspector) = `1014 pt`.

```text
+-----------------------+---+----------------------------------------+---+----------------------------------+
| Work ▾   soma-local   |   | [AC] Acme Core  ·  Soma Core           |   | Inspector: clara [lead]          |
| ws: oos ▾  (2 local)  |   | Main Pane (420 pt)                     |   | 360 pt                           |
| [AC] Acme Core ▾      |   |----------------------------------------|   |----------------------------------|
|-----------------------|   | > Thread with clara (Work / oos)       |   | Profile:   Work (profile:work)   |
| ▾ [S] Soma Core (3)   |   |   clara: Ready to organize Acme Core.  |   | Workspace: oos (switch: ⇧⌘W)     |
|     ★ clara [lead]    |   |   You:   Pin dr-eggbot above team.     |   | Space:     [AC] Acme Core        |
|       kit             |   |                                        |   | Host:      soma-local (…a001)    |
|       vex             |   | [Draft: preserved per profile_id]      |   | Peer:      acme-nas (…a002)      |
|   ○ dr-eggbot (peer)  |   |                                        |   | Harness:   claude_code (Work)    |
|-----------------------|   |                                        |   | Env keys:  CLAUDE_CONFIG_DIR     |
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
| Work ▾   soma-local   |   | < Back  [AC] Acme Core  ·  clara [lead]|
| ws: oos ▾  (2 local)  |   | In-Place Main / Detail (420 pt)        |
| [AC] Acme Core ▾      |   |----------------------------------------|
|-----------------------|   | Profile: Work   ws: oos (⇧⌘W switch)   |
| ▾ [S] Soma Core (3)   |   | Host: soma-local   Peer: acme-nas      |
|     ★ clara [lead]    |   |----------------------------------------|
|       kit             |   | Thread (1)                             |
|       vex             |   | clara: Ready to organize Acme Core.    |
|   ○ dr-eggbot (peer)  |   |                                        |
|-----------------------|   |                                        |
| Inbox (2) · Approvals |   |                                        |
| Chat · Docs / Vaults  |   | [Composer — draft keyed w/ profile_id] |
+-----------------------+---+----------------------------------------+
```

#### Desktop `652 pt` (1-pane overlay drawer)

Below `653 pt` (`232 + 1 + 420`), the `232 pt` sidebar collapses into an overlay drawer toggled via `⌘B` or toolbar button.

```text
+--------------------------------------------------------------------+
| [☰ Sidebar]  Work / oos / [AC] Acme Core · clara [lead]    [⌘K]    |
|--------------------------------------------------------------------|
| Main Pane (full 652 pt; drawer overlays when ⌘B pressed)           |
|   Profile: Work  ws: oos (⇧⌘W)  Space: [AC] Acme Core              |
|   clara: Ready to organize Acme Core.                              |
|   [Composer — draft keyed w/ profile_id]                           |
+--------------------------------------------------------------------+
```

#### TUI `120 × 36` (3-pane wide)

Header, divider, and key bar are exact **120** display columns with dividers at columns **23** and **78** (1-based: `[22, 54, 42]`, `22 + 1 + 54 + 1 + 42 = 120`).

```text
Work / oos / Acme Core| Soma Core > clara [lead]                    [BROWSE] | clara [lead] (local)            [INSPECT]
----------------------+------------------------------------------------------+------------------------------------------
v [S] Soma Core (3)   | Thread: clara  (Work / oos / [AC] Acme Core)         | Profile:   Work (profile:work)
> * clara [lead]      |                                                      | Workspace: oos (switch: g w)
    kit               | clara: Ready to organize Acme Core.                  | Space:     [AC] Acme Core (rev 7)
    vex               |                                                      | Squad:     Soma Core (lead pinned first)
  o dr-eggbot (peer)  | [Peers: acme-nas ONLINE via soma-local]              | Peer:      acme-nas (via soma-local)
----------------------|                                                      | Harness:   claude_code (Work default)
  Inbox          (2)  |                                                      | Env keys:  CLAUDE_CONFIG_DIR (redacted)
  Approvals      (1)  |                                                      |
  Chat           (1)  |                                                      |
  Docs / Vaults       |                                                      |
  Views / Projects    |                                                      |
  Agents & Squads     |                                                      |
  Settings            |                                                      |
:cmd  Tab:pane  g w:ws  []:space  g:nav  h/l:fold  J/K:move  i:insp  ?:help  q:quit                [BROWSE|Work|oos|Lcl]
```

#### TUI `80 × 24` (1-pane stack + switcher)

Exact `80`-col width; pressing `g` opens the Profile / Workspace (`g w`) / Space / destination switcher matching the same order.

```text
Work / oos / [AC] Acme Core | soma-local (Peer: acme-nas)               [BROWSE]
--------------------------------------------------------------------------------
v [S] Soma Core (3)
>*  clara [lead]        local   - Ready to organize Acme Core.
    kit                 local   - Builder
    vex                 local   - Adversarial reviewer
  o dr-eggbot           peer    - acme-nas (via soma-local)
--------------------------------------------------------------------------------
Nav: Inbox(2) Approvals(1) Chat(1) Docs Views Projects Agents Auto Settings
:cmd  g:nav  g w:ws  []:space  h/l:fold  J/K:move  Enter:open       [80x24|Work]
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
| `PS-08` | Breakpoints & non-color cues | Desktop captures at `1014`, `653`, and `652 pt` (light/dark, VoiceOver) and TUI PTY captures at `120×36` (dividers at cols 23 & 78) and `80×24` (`NO_COLOR=1`, ASCII mode). |
