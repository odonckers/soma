# Soma Desktop & Soma TUI Design and Interaction Specification

| Field | Value |
| --- | --- |
| **Spec ID** | `SOMA-SPEC-CLIENTS` |
| **Version** | `1.0.0` |
| **Status** | Living Specification |
| **Governing ADRs** | [ADR-0003](../adr/0003-synapse-open-wire-protocol.md), [ADR-0004](../adr/0004-unified-soma-canonical-naming.md), [ADR-0005](../adr/0005-engram-dual-scope-documents-and-vaults.md), [ADR-0007](../adr/0007-apple-first-local-node-and-tailscale-networking.md), [ADR-0008](../adr/0008-cognitect-adrs-and-openid-living-specifications.md), [ADR-0009](../adr/0009-glass-box-xdg-and-zero-friction-ux.md), [ADR-0010](../adr/0010-interoperable-task-backends.md), [ADR-0012](../adr/0012-profiles-spaces-and-bot-configurable-layout.md), [ADR-0013](../adr/0013-pairing-mode-multi-human-group-chat.md), [ADR-0014](../adr/0014-structured-run-observability-and-waterfall-trace.md), [ADR-0015](../adr/0015-glass-box-lightweight-ontology-in-engram-vaults.md) |
| **Normative References** | RFC 2119, RFC 8174, [`.ael/system.k`](../../.ael/system.k), [DESIGN.md](../../DESIGN.md), [synapse.md](../protocol/synapse.md), [authorization.md](../architecture/authorization.md), [onboarding-discovery.md](../architecture/onboarding-discovery.md), [terminology.md](../architecture/terminology.md), [profiles-spaces.md](../architecture/profiles-spaces.md), [group-chat-pairing.md](../architecture/group-chat-pairing.md), [observability.md](../architecture/observability.md) |

Canonical Phase 3 design and interaction contract for **Soma Desktop** (`apps/desktop`, Rust + GPUI desktop client / macOS `Soma.app`) and **Soma TUI** (`soma` / `apps/tui`, Rust + Ratatui terminal client) in **soma**.

Both clients speak **Synapse** (`synapse`) to **Soma Node** (`soma` / `somad`, live orchestration, runs, issues, approvals, sessions, federation) and **Engram** (`engram` / `engramd`, durable Markdown memory, recall, priming, and Vaults/Docs). This specification reconciles [multica-carryover.md](multica-carryover.md), [authorization.md](../architecture/authorization.md), and the Apple Ecosystem First client-node topology.

> [!IMPORTANT]
> **Legacy Highlands/dither styling is retired in both clients.** Neither Soma Desktop nor Soma TUI ships Highlands textures, dithered gradients, decorative scanlines, or retro borders. Visual hierarchy comes from surface contrast, typography, hairline dividers, spacing, and crisp focus indicators.

---

## Table of Contents

1. [Scope and Non-Goals](#1-scope-and-non-goals)
2. [Design References and Decisions](#2-design-references-and-decisions)
   - [2.1 Multica Carry-Over Evaluation and Design Direction](#21-multica-carry-over-evaluation-and-design-direction)
3. [Soma Desktop Design Tokens (GPUI, Logical Points)](#3-soma-desktop-design-tokens-gpui-logical-points)
4. [Soma TUI Layout and Terminal Rules (Ratatui, Cells)](#4-soma-tui-layout-and-terminal-rules-ratatui-cells)
5. [Shared Keyboard, Focus, and Accessibility Rules](#5-shared-keyboard-focus-and-accessibility-rules)
6. [Surface Contracts](#6-surface-contracts)
   - [6.1 Sidebar](#61-sidebar)
   - [6.2 Inbox](#62-inbox)
   - [6.3 Projects](#63-projects)
   - [6.4 Board and List](#64-board-and-list)
   - [6.5 Issue and Runs](#65-issue-and-runs)
   - [6.6 Chat and Sessions](#66-chat-and-sessions)
   - [6.7 Squads and Agents](#67-squads-and-agents)
   - [6.8 Approvals](#68-approvals)
   - [6.9 Docs / Vaults](#69-docs--vaults)
   - [6.10 Views](#610-views)
   - [6.11 Autopilot](#611-autopilot)
   - [6.12 Settings (Account, Workspace, Infrastructure)](#612-settings-account-workspace-infrastructure)
7. [Synapse Data Boundary and Capability Flags](#7-synapse-data-boundary-and-capability-flags)
8. [Live Streaming, Reconnect, Local Node Lifecycle, and Approval Safety](#8-live-streaming-reconnect-local-node-lifecycle-and-approval-safety)
   - [8.1 Log Streaming and Reconnect](#81-log-streaming-and-reconnect)
   - [8.2 Approval Safety Invariants](#82-approval-safety-invariants)
   - [8.3 Local Soma Node Attach and Lifecycle UX (Soma Desktop)](#83-local-soma-node-attach-and-lifecycle-ux-soma-desktop)
   - [8.4 iOS Phase Alignment (`OOS-19`)](#84-ios-phase-alignment-oos-19)
9. [Worked Layouts (`OOS-4`)](#9-worked-layouts-oos-4)
10. [Phase 3 Walkthrough and Verification Matrix](#10-phase-3-walkthrough-and-verification-matrix)
11. [Security Considerations](#11-security-considerations)

## Requirements Notation

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"NOT RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as shown here.

---

## 1. Scope and Non-Goals

**In scope:**
- Concrete visual tokens, layout breakpoints, focus/selection rules, motion rules, and terminal fallbacks for Soma Desktop and Soma TUI.
- Structural evaluation of [multica-carryover.md](multica-carryover.md) and its 15 reference screenshots under `docs/design/assets/multica/`.
- Stable, citable contracts for the wireframe-aligned shell (`OOS-45` / `Soma.pdf`), the **Bot Orchestrator Thread & Auxiliary Panel Inspector** (`OOS-48`), and the **Three Bot View Layout Modes & Hidden Internal Routing Threads** (`OOS-49`): platform-native chrome (top-right **Inbox** icon; **Settings** in the macOS menu bar / Windows-Linux `...` overflow menu / `⌘,`), Profile-wide cross-node **bot-only Favorites grid**, **node-grouped sidebar** opening the **Node Panel** (bots grid, Tasks + Projects + Autopilot, Documents / Vaults including Shared Terminology / Glossaries), bot workload badges (`△` waiting incl. approvals + in-progress count), fold-only `Team folder ⌄` with `☆` lead pinned first, drag-and-drop & keyboard task/project dispatch, bottom **Profile-separated Space icon rail** (`○ ☆ | △`), **Synapse-driven Bot View modes** (`bot_role: "worker" | "lead"`, `direct_chat_allowed: bool` — Mode 1 Direct-Chat Worker, Mode 2 No-Direct-Chat master-detail, Mode 3 Team Lead with zero personal execution slots, `Project Sets & Assignments` rail / 50/50 Kanban split at `>= 1280 pt`, and hidden WAL-backed `SessionKind::InternalRoutingThread` threads with two-speed `intake_policy`, inline routing receipt chips, and message-bubble rerouting), **task primary-panel takeover** (live activity/run stream, keeping ordinary Issue Detail navigation separate), context-aware **Auxiliary Inspector** (cost & token usage, compact live activity log, Next Up, outbound/inbound delegation & reach graph, active Autopilot schedules), and **per-bot full configuration & inspection access** (`soul.md`, memory/Vault scopes, documents/mounts/glossaries, `OOS-28` harness/provider overrides, concurrency limits for workers, delegation permissions, active schedules).
- Local **Soma Node** attach/lifecycle UX for Soma Desktop (`ExternalService` vs. `DesktopManaged`), external tracker projection UX (`external_ref` badge/link, `TrackerHealth` inline banner, conflict/offline draft preservation, manual `Sync now` over Synapse `"external_trackers"`), Settings → Infrastructure views (**Soma Nodes**, **Trackers**, **Circles**, **Vaults**, **Peer Grants**, **Tailscale**), and an **iOS Phase Alignment** note for `OOS-19`.
- Shared keyboard action table (`⌘/` for Help, `⌥⌘B` for Inspector / Auxiliary Panel, `⌘,` for Settings), event-streaming semantics, reconnect reconciliation, and approval safety invariants.
- Worked layouts for `OOS-4` across desktop and terminal viewports and a repeatable Phase 3 verification walkthrough.

**Non-goals:**
- No Rust/GPUI/Ratatui client scaffolding or UI code in this document.
- No Synapse wire-protocol changes; missing capabilities are flagged explicitly in Section 7.
- No Highlands/dither compatibility theme.
- No live multi-cursor Collab WebSocket co-editing in v1 (optimistic revision checks with `--base-revision` ship first).
- No direct client-to-external-node connections from Soma Desktop (cross-host federation runs node-to-node over Tailscale), and **zero direct client-to-tracker HTTP connections** (GitHub, GitLab, Redmine, and plugin sync run exclusively inside the project-owning `somad` per [ADR-0010](../adr/0010-interoperable-task-backends.md)).

---

## 2. Design References and Decisions

| Reference | Principle Adopted | Concrete Soma Decision |
|---|---|---|
| [Apple macOS HIG — Sidebars](https://developer.apple.com/design/human-interface-guidelines/sidebars) | Adaptive navigation hierarchy with native window chrome | Keep macOS traffic lights + sidebar toggle on the left and the **Inbox** icon button on the top-right of the sidebar header. On Windows/Linux, pair the sidebar toggle with a `...` overflow button holding all menu-bar actions (including Settings) and keep `- □ ×` window controls on the right. Restrict vibrancy to the `232 pt` sidebar with opaque fallback. |
| [Arc — Spaces and pins](https://resources.arc.net/hc/en-us/articles/44412972248471-Arc-Sunset-Key-Dates-and-What-to-Expect) | Cross-space favorites grid and bottom Space icon rail | Place a **bot-only Favorites tile grid** (`Bot` name + `node` subtitle) at the top of the sidebar spanning **any node within the active Profile** (hard Profile isolation preserved). Place Space icons along a bottom rail (`○ ☆ \| △`) with a vertical divider separating **Profiles**. Project pins live inside **Projects** rather than as a top-level sidebar list. |
| [Things — Quick Find](https://culturedcode.com/things/support/articles/2803584/) | Direct keyboard jumps from anywhere | `⌘K` (Soma Desktop) and `:` (Soma TUI) open a unified command and jump palette *(visual layout proposed — no public Multica screenshot)* covering workspaces, projects, issues by ID/title, Docs / Vaults, sessions, agents, squads, settings, and actions. |
| [Zed — Key Bindings and Contexts](https://zed.dev/docs/key-bindings) | Focus-scoped actions and predictable precedence | Single-key browse shortcuts (`c`, `m`, `v`) fire only in browse contexts. Precedence is strictly: **Modal > Editor > Pane > Workspace**. Right inspector toggles with `⌥⌘B` so `⌘/` stays Help/Keymap. |
| [Linear — Board Layout](https://linear.app/docs/board-layout) | Consistent selection and workflow order across List and Board | Both views read the same project-defined workflow order and share the same active filter set and selected object ID when toggling views (`v`). |
| [Multica Carry-Over Audit](multica-carryover.md) | Proven multi-agent ergonomics without SaaS/Electron clutter | Keep grouped triage, Chat-first Project split, workflow handoff previews, inspectable runs/wakeups, and agent-vs-runtime separation; drop dual-rail chrome, floating bottom bar, browser tabs, and nested log modals. |
| [Circles, Vaults & Authorization](../architecture/authorization.md) | Deny-by-default OBO scoping across Soma Node and Engram | Surface authorized audience and effective access in Docs / Vaults and composer labels; enforce human-only approvals; purge cached state immediately on `VisibilityRevoked`. |

### 2.1 Multica Carry-Over Evaluation and Design Direction

Reviewed against all 15 public screenshots in `docs/design/assets/multica/` (`01`–`15`):

**Stay faithful to Multica's proven ergonomics:**
- **Grouped Inbox triage (`02`):** Issue-grouped rows, `Inbox / Snoozed / Archived` tabs, inline triage bar, `H/E/D/U/Z` loop, and *Key updates only* keep multi-agent noise readable without losing history.
- **Private Lead Agent chat beside shared work (`03`–`04`):** Separating personal planning context from shared Issues and Overview prevents private thinking from leaking into team records while keeping progress visible.
- **Workflow previews and inspectable runs (`05`–`09`):** Showing handoff targets before status moves, attaching wakeups inline, folding quiet activity rows with thread Resolve/Unresolve, and exposing timing/context receipts in execution logs make autonomous runs auditable.
- **Agent identity distinct from runtime health (`10`–`15`):** Keeping reusable agent/squad/skill config separate from machine/node availability and workload lets operators swap harnesses without rewriting roles.

**Elevate and simplify with native Apple HIG / GPUI craft:**
- **Single unified chrome:** Collapse Multica's dual-rail left nav (`01`) into one native `232 pt` adaptive macOS sidebar (preserving the `1014 pt` 3-pane breakpoint), one unified `48 pt` toolbar, and one reusable `360 pt` right inspector toggled via `⌥⌘B`.
- **Drop web/Electron chrome:** Remove the second icon rail, the bottom-bar floating chat strip (`Ask Multica` / `⌘J`), the multi-tab browser bar (`+`), and nested execution-log modal windows (`08`). Live logs render inline inside the reusable inspector (with full-pane expansion in Soma TUI).
- **No silent automation surprises:** Moving keyboard focus never marks Inbox rows read; run completion never flips issue status unless **Soma Node** emits an authoritative transition; opening search results never dispatches work; approvals never steal focus.

**Reconciled conflicts with earlier audit notes:**
1. **Chat-first Project default on both clients:** [multica-carryover.md](multica-carryover.md) §3 suggested Soma TUI default straight to Issues List/Board. Confirmed direction overrides that: **both** Soma Desktop and Soma TUI open **Chat first** in the main pane with shared **Issues** or **Overview** alongside (stacked with explicit Back and switcher on narrow viewports).
2. **Local-node workspace switching in Desktop:** Earlier phrasing implied direct multi-host switching inside Soma Desktop. Confirmed Apple Ecosystem First topology overrides that: **Soma Desktop always attaches to its local Soma Node** (`ExternalService` or `DesktopManaged`) and switches **workspaces** on that local node. It **never** connects directly to external nodes; cross-host federation happens node-to-node over Tailscale. Peer names in the UI identify **provenance and dispatch targets**, not client connection endpoints.

**Proposals pending future visual references (no public Multica screenshot):**
- **Docs / Vaults** (sidebar tree, folder sorting, anchored comments, effective-access badges) — *Proposal*.
- **Command Palette (`⌘K` / `:`)** (grouped overlay layout, provenance chips, trailing *Hand to agent* action) — *Proposal*.
- **Optimistic-revision conflict / co-editing** (`--base-revision` conflict banner with draft preservation; live multi-cursor Collab WebSocket deferred from v1) — *Proposal*.

---

## 3. Soma Desktop Design Tokens (GPUI, Logical Points)

### 3.1 Window Chrome and Surfaces

Keep the platform control inset clear. Only empty toolbar space drags the window. Collapse secondary commands into More before shortening the breadcrumb. Compose a GPUI window root with separate focus handles and action contexts for navigation, collection, detail, and overlay. Keep selection and scroll anchors outside virtualized rows. Update the affected view by scoped ID without rebuilding the window on each stream event.

- **Native window controls (platform-specific chrome):**
  - **macOS:** Traffic lights (`● ● ●`) + sidebar toggle (`⌘B`) inset at the leading edge of the sidebar header; **Inbox** icon button at the top-right of the sidebar header (opens the user-grouped Inbox panel, including Approvals). **Settings** lives in the macOS menu bar and `⌘,` — keeping the sidebar uncluttered.
  - **Windows / Linux:** Sidebar toggle + `...` overflow button on the left (all menu-bar items, including **Settings**, live inside `...`), with system window controls (`- □ ×`) on the right.
  - Support standard titlebar dragging (empty space only), window edge resizing, system titlebar double-click preference, and native full screen.
- **Unified toolbar height:** `48 pt` across the main window. Contains current workspace/project/node breadcrumb, view switcher (`Chat | Issues | Overview` or `List | Board`), search trigger (`⌘K`), Auxiliary Panel / Inspector toggle (`⌥⌘B`), and local **Soma Node** status pill (`soma@local`, `ExternalService` / `DesktopManaged`, peer count).
- **Vibrancy policy:** Limited exclusively to the Sidebar navigation layer. Use an opaque `panel` fill (`#F5F6F8` light / `#24272E` dark) whenever **Reduce Transparency** is enabled, the window is inactive on platforms where vibrancy degrades contrast, or vibrancy is unavailable.
- **Depth and borders:** Flat content surfaces with `1 px` (logical `1 pt` or hairline) dividers. Drop shadows appear **only** on floating layers (popovers, command palette, approval/confirmation sheets, context menus).

### 3.2 Typography Scale

All sizes are logical points (`pt`) as `size / line-height`. Rows and containers scale vertically with user text-size preferences rather than clipping ascenders/descenders.

| Role | Family | Weight | Size / Line-Height | Usage |
|---|---|---|---|---|
| `heading` | System UI | Semibold (600) | `17 / 22 pt` | View titles, issue title header, sheet titles |
| `body` | System UI | Regular (400) | `13 / 18 pt` | Issue descriptions, list rows, chat messages, controls |
| `meta` | System UI | Medium (500) | `11 / 16 pt` | Timestamps, badges, section labels, counts, key hints |
| `mono` | System Mono | Regular (400) | `12 / 18 pt` | Live run logs, issue IDs (`OOS-4`), diffs, terminal snippets |

### 3.3 Spacing, Sizing, and Radii

Use `16 pt` pane gutters, `8 pt` between a `16 pt` icon and text, `48 pt` two-line rows, and `12 pt` card padding. Keep a `1 pt` split reservation even when painting a single physical pixel at 2×. Use a `4 pt` downward offset, `12 pt` blur, and `16%` black shadow on floating surfaces. At 200% text size grow rows and re-evaluate pane fit before clipping controls.

| Token | Value | Usage |
|---|---|---|
| Spacing grid | `4 / 8 / 12 / 16 / 24 / 32 pt` | All padding, gaps, and margins snap to this scale |
| Default row height | `32 pt` | Sidebar items, list rows, inbox rows, roster rows (grows with dynamic text) |
| Minimum hit area | `28 × 28 pt` | All interactive buttons, icon triggers, checkboxes, close/dismiss controls |
| Control radius | `6 pt` | Buttons, inputs, badges, chips, row selection highlights |
| Sheet / popover radius | `10 pt` | Command palette, menus, approval sheets, confirmation dialogs |
| Divider width | `1 pt` | Hairline separators between Sidebar, Main/Collection, and Inspector/Companion panes |

### 3.4 Color Tokens (sRGB, Light / Dark Parity)

Verify the opaque pairs below using sRGB relative luminance. Test actual composited vibrancy layers at **≥ 4.5:1** for normal text and **≥ 3.0:1** for UI controls and focus rings.

| Token | Light | Dark | Notes |
|---|---|---|---|
| `canvas` | `#FFFFFF` | `#191B20` | Primary content area (list, board, issue detail, chat transcript, docs) |
| `panel` | `#F5F6F8` | `#24272E` | Sidebar opaque fallback, toolbars, grouped headers, inspector chrome |
| `elevated` | `#FFFFFF` | `#2C303A` | Floating sheets, popovers, command palette |
| `hover` | `#EBEEF2` | `#2F333C` | Pointer hover surface on transparent/canvas items |
| `pressed` | `#E0E4EA` | `#383D48` | Active press state |
| `selection` | `#E0ECFF` | `#253E61` | Active selected row/card fill (distinct from focus ring) |
| `selection_inactive` | `#E8EBEF` | `#313640` | Selected row/card when its pane or window does not hold focus |
| `text` | `#191B20` | `#F5F6F8` | Primary readable text |
| `secondary` | `#525B68` | `#BAC2CD` | Metadata, timestamps, secondary labels |
| `disabled` | `#525B68` | `#BAC2CD` | Unavailable action with lock, readable reason, and no hover response |
| `border` | `#D1D6DE` | `#3A404B` | Hairline dividers and passive containers |
| `border_strong` | `#6E7785` | `#8A93A2` | Input outlines, checkboxes, active control borders |
| `accent` | `#0056BC` | `#84BEFF` | Primary links, active indicators, checked controls |
| `accent_hover` | `#00469A` | `#A1CEFF` | Primary button hover fill |
| `accent_pressed` | `#00387C` | `#66AEFF` | Primary button pressed fill |
| `accent_text` | `#FFFFFF` | `#111827` | Label color on `accent` / `accent_hover` / `accent_pressed` |
| `focus_ring` | `#0056BC` | `#84BEFF` | `2 pt` keyboard focus ring, drawn with `2 pt` clearance outside control bounds |
| `success` / `success_bg` | `#116B3C` / `#E6F4EC` | `#63D095` / `#183326` | Completed runs, healthy node, approved state |
| `warning` / `warning_bg` | `#8A4F00` / `#FDF1DC` | `#F2B857` / `#3B2B14` | Run-start warnings, paused/stale/mismatch state, expiring approvals |
| `danger` / `danger_bg` | `#B3261E` / `#FBEAEA` | `#FF8980` / `#3F1E1E` | Denied/failed states, destructive confirmations, expired approvals |
| `info` / `info_bg` | `#0056BC` / `#E0ECFF` | `#84BEFF` / `#253E61` | Running indicators, reconnect notices, informational badges |

**Minimum opaque contrast** across each listed set, rounded to two decimals. Compare unrounded values to the threshold. Decorative dividers carry no essential state.

| Foreground | Backgrounds | Light | Dark | Minimum |
|---|---|---|---|---|
| `text` | `canvas`, `panel`, `elevated`, `hover`, `pressed`, `selection`, `selection_inactive` | 13.50 | 10.01 | 4.5:1 |
| `secondary`, `disabled` | Same seven surfaces | 5.39 | 6.02 | 4.5:1 |
| `accent` | Same seven surfaces | 5.38 | 5.56 | 4.5:1 |
| `accent_text` | `accent`, `accent_hover`, `accent_pressed` | 6.87 | 7.66 | 4.5:1 |
| `focus_ring`, `border_strong` | Same seven surfaces | 3.55 | 3.49 | 3:1 |
| `success` | `success_bg` | 5.80 | 7.13 | 4.5:1 |
| `warning` | `warning_bg` | 5.87 | 7.63 | 4.5:1 |
| `danger` | `danger_bg` | 5.62 | 6.46 | 4.5:1 |
| `info` | `info_bg` | 5.76 | 5.56 | 4.5:1 |

### 3.5 Selection vs. Focus Ring

- **Selection** uses a tinted surface fill (`selection` when its pane is active, `selection_inactive` when unfocused).
- **Focus** uses a `2 pt` solid `focus_ring` stroke offset by `2 pt` clear gap around the focused element or row.
- Selection and focus are independent: moving focus with `Tab` or opening a palette keeps the underlying selection visible via `selection_inactive`.

### 3.6 Motion

| Interaction | Duration | Curve | Reduce Motion Behavior |
|---|---|---|---|
| Control hover / press / toggle | `100 ms` | Linear / ease-out | Instant state change |
| Pane open / close, drawer slide, sheet present | `180 ms` | Cubic ease-out | Remove spatial travel; instant swap or brief cross-fade only |
| Individual streaming log lines | `0 ms` | None | **Never animate individual log events** |

### 3.7 Adaptive Pane Breakpoints

Default widths in logical points with `1 pt` hairline dividers. **Never require a fourth pane.**

- **Navigation (Sidebar):** `232 pt` default (collapsible via `⌘B` / toolbar toggle).
- **Main / Collection (Chat, Inbox, Board, List, Docs, Roster):** `420 pt` minimum.
- **Inspector / Companion / Auxiliary Panel:** `360 pt` default when docked (toggled via `⌥⌘B`). When viewing a bot, hosts the right **Auxiliary Panel**: pinned **`Main chat`** standing orchestrator row at the top, **`Assigned tasks`** (`Waiting`, `In progress`, `Up next` with explicit `[ + ]` concurrency slots), and the **context-aware Inspector** (cost & token usage, compact live activity log, Next Up, delegation & reach graph, active Autopilot schedules) scoped to the active thread or task (§6.5). In Project Chat-first view, hosts the Issues/Overview companion; on detail open, hosts Issue Detail, Thread, Run Log, or Outline.

Combined fit thresholds:
- **Lead 50/50 Kanban split (`≥ 1280 pt`, Mode 3a):** `232 + 1 + 603 + 1 + 603 = 1440 pt` (at `1440×900`) and `232 + 1 + 523 + 1 + 523 = 1280 pt` (at `1280 pt`). Opens **`Main chat`** on the left and the full **Kanban board** (`280 pt` min lanes, `12 pt` gaps, horizontal scrolling) on the right. Below `1280 pt`, the docked `360 pt` rail renders compact status-grouped Project Sets (`Blocked` / `Waiting` / `In progress` / `Review`), and selecting/expanding a project promotes the Kanban board into the primary canvas.
- **3-pane docked (`≥ 1014 pt`):** `232 + 1 + 420 + 1 + 360 = 1014 pt` (`1280 pt`: `232+1+686+1+360`; `1440 pt`: `232+1+846+1+360`). In **Mode 2 (no-direct-chat master-detail)**, content panes reverse to **list → detail**: `232 + 1 + 360 + 1 + 420` (`1014 pt`), `232 + 1 + 360 + 1 + 686` (`1280 pt`), `232 + 1 + 360 + 1 + 846` (`1440 pt`). Extra width goes to Main/detail (up to comfortable line length).
- **2-pane in-place detail (`653 – 1013 pt`):** `232 + 1 + 420 = 653 pt`. Sidebar and Main are visible; opening a companion or detail replaces Main in place with an explicit `< Back` control returning focus/scroll to the exact row or draft.
- **1-pane drawer (`< 653 pt`):** Below Sidebar + Main fit, collapse Sidebar into an overlay drawer toggled from the toolbar; primary content occupies full width and detail opens in place.

### 3.8 State Restoration

Keep **view state** separate from **draft storage**:
- **View state** (`focus target`, `scroll offset`, `active filters`, `selected IDs`, `bot_selection` = `Main chat` | assigned task ID, log `follow` state): keyed by `(account_id, profile_id, local_node_id, workspace_id, object_id)`.
- **Draft storage** (unsent compose text): keyed by `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)`, where `host_id` records the origin/provenance host for peer work and `profile_id` isolates drafts across Profiles ([profiles-spaces.md](../architecture/profiles-spaces.md)).

**Fresh bot open vs. resuming a view (and remembered cursor vs. keyboard focus):**
- **Opening a bot** (clicking a bot row or Favorite tile, pressing `Return` on a bot in the Sidebar/Node Panel, or jumping to a bot via `⌘K` / `:`) is a **fresh open**:
  - When `direct_chat_allowed == true` (Modes 1 & 3a), it selects the bot's pinned **`Main chat`** standing orchestrator thread in the primary **Main** pane and sets the remembered Auxiliary cursor (`aux_cursor_row = "main_chat"`).
  - When `direct_chat_allowed == false` (Modes 2 & 3b), **`Main chat`, composer, and `⌥⌘M`/`g o` are omitted**. Focus lands directly on the **Tasks** (worker) or **Project Sets & Assignments** (lead) list pane, with selected detail on the right (`120×36` TUI keeps dividers fixed at cols `23` and `78`: `22+1+54+1+42` in list → detail order). Selection never starts work.
- **Actual keyboard focus is separate from `aux_cursor_row`:**
  - On **fresh open** with `direct_chat_allowed == true`, actual keyboard focus lands in **Main** (`Main chat`) at **every** breakpoint — including docked 3-pane (`Desktop ≥ 1014 pt`, `TUI 120×36`) and stacked/hidden-Auxiliary layouts (`Desktop < 1014 pt`, `TUI 80×24`, `60×16`) — so arrow/scroll keys always target the visible `Main chat` pane.
  - Pressing `Tab`, `⌥⌘B` (Desktop), or `i` (TUI) moves focus into the **Auxiliary Panel**, highlighting the remembered `aux_cursor_row` (initially `>* Main chat`).
- **Resuming a view** (switching back via browser-style `< Back` / `Esc`, returning from a modal/overlay, resizing across `1014 / 653 / 652 pt` or `120×36 / 80×24 / 60×16`, or reconnecting after a transient socket drop with unchanged `profile_id`) restores the exact prior `bot_selection` (`Main chat` or active task), `aux_cursor_row`, `focus_pane` (falling back to Main if the previously focused pane is hidden at the new breakpoint), primary-panel scroll offset, run-log `follow` / `[PAUSED +N]` state, and unsent `Main chat` or task-reply draft.

Switching accounts on the same local node and workspace never exposes or restores another account's private Lead Agent draft. Switching workspaces or reconnecting restores only the active account's exact anchor and conversation/reply draft rather than resetting to row 0.

---

## 4. Soma TUI Layout and Terminal Rules (Ratatui, Cells)

All Soma TUI dimensions are in terminal **columns × rows** (character cells).

### 4.1 Breakpoints

At undersized dimensions preserve drafts and disable decisions until the full review is accessible. Clip hints before identifiers and render nothing into zero-sized regions. Restore the cursor, alternate screen, and input mode on exit or error.

Evaluate viewport checks **in order** against both minimum width **and** minimum height so every `(cols, rows)` pair has an unambiguous layout (including mixed dimensions such as `119×36` and `80×23`):

1. **Wide (3-pane)** — `cols >= 120` **and** `rows >= 36`: `22` col Sidebar + `1` divider + `54` col Main/Collection + `1` divider + `42` col Inspector/Companion (`22 + 1 + 54 + 1 + 42 = 120`). Give columns beyond 120 to Main/Collection. Bottom row reserved for contextual key bar. **Never require a fourth pane.**
2. **Standard (1-pane stack)** — `cols >= 80` **and** `rows >= 24`: single primary pane (`full width`) with explicit navigation switcher (`g` / `:`) and stacked push/pop navigation with explicit Back (`Esc`). Covers e.g. `119×36` and `80×24`. Header keeps node + workspace + view identifiable.
3. **Compact** — `cols >= 60` **and** `rows >= 16`: prioritizes current item title, scrollable body/list content, and a compact contextual key bar. Covers e.g. `80×23` and `60×16`. Secondary metadata hides into detail view.
4. **Minimum / Undersized** — `cols < 60` **or** `rows < 16`: render a clean non-panicking frame showing the current view title, object ID, one actionable line of content or a concise resize hint (e.g. `Resize >= 60x16 for full view`), and `:` / `q` key hints. Never panic, overflow, or corrupt the alternate screen.

### 4.2 Unicode, Clipping, and Wrapping

- Compute widths with Unicode display width (`unicode-width`), never byte length or `chars().count()`.
- Truncate single-line cells with a single ellipsis (`…`, width 1) in Unicode mode or `...` (width 3) in ASCII mode, keeping the **ID prefix intact** (`OOS-4`) whenever possible.
- Wrap body text, descriptions, and chat transcripts at word boundaries within the pane's inner width (excluding borders/dividers). Never split inside an ANSI escape sequence or grapheme cluster.
- Preserve exact stable IDs (`OOS-4`, run IDs, approval IDs) and canonical action names across all breakpoints.

### 4.3 Focus vs. Selection Markers

Terminal cells cannot rely on a `2 pt` offset ring, so Soma TUI distinguishes focus and selection with **two separate markers** that work even in monochrome:

| State | Unicode Mode | ASCII Mode | Styling (when color enabled) |
|---|---|---|---|
| **Focused row (cursor)** | `>` in gutter col 0 | `>` in gutter col 0 | Reverse video or bold accent marker |
| **Selected item (marked)** | `●` / `*` in marker col 1 | `*` in marker col 1 | Tinted selection background if supported |
| **Both focused & selected** | `>●` | `>*` | Both markers visible simultaneously |
| **Unfocused active pane border** | `─│` dim | `-\|` plain | Normal/dim text, no highlight |
| **Focused pane border** | `━┃` or `─│` highlighted | `=\|` or `+\|` | Bold / accent border |

### 4.4 ASCII and No-Color Fallbacks

- Respect `NO_COLOR`, `TERM=dumb`, and an explicit `--no-color` / `--ascii` flag.
- In no-color mode, convey state via **text labels and markers** (`[RUNNING]`, `[BLOCKED]`, `[UNREAD]`, `[EXPIRED]`, `[OFFLINE]`, `[SYNCING]`, `[RATE LIMITED]`, `[TRACKER OFFLINE]`, `[TRACKER AUTH FAILED]`, `[PENDING PUSH]`, `[CONFLICT]`, `>`, `*`), never color alone.
- In ASCII mode, replace box-drawing characters (`│`, `─`, `┌`, `┐`, `└`, `┘`), bullets (`●`, `·`), arrows (`←`, `→`, `↑`, `↓`), and ellipses (`…`) with `|`, `-`, `+`, `*`, `.`, `<`, `>`, `^`, `v`, and `...`.

---

## 5. Shared Keyboard, Focus, and Accessibility Rules

### 5.1 Context Precedence

Input events resolve from innermost to outermost layer:

**Modal / Sheet** > **Text Editor / Compose** > **Focused Pane** > **Workspace / Global**

A lower layer never intercepts a key handled by a higher layer.

### 5.2 Shared Action Table

Rank authorized jumps by exact scoped ID, title prefix, then recency. Show workspace, type, and peer provenance before activation. Opening a search result never dispatches work. On dismissal restore the invoking control by ID. If removed, focus the next visible sibling, previous sibling, or pane heading in that order and announce the change.

| Action | Soma Desktop (GPUI) | Soma TUI (Ratatui) | Scope | Notes |
|---|---|---|---|---|
| Command / Quick Find | `⌘K` | `:` | Global | Jumps to workspaces, projects, issues, Docs / Vaults, sessions, agents, settings, actions *(proposal layout)* |
| Toggle / focus Sidebar | `⌘B` | `g` | Global / Browse | Collapses/expands Desktop sidebar; opens TUI navigation switcher (`g` chords below) |
| Open Node Panel | Click `node` header / `Return` | `Return` on `node` header | Sidebar | Opens bots grid, Tasks + Projects + Autopilot, and Documents / Vaults (incl. glossaries) |
| Toggle right Inspector / Auxiliary Panel | `⌥⌘B` | `i` | Global / Browse | Opens/closes `360 pt` / `42 col` pane (`Main chat`, `Assigned tasks` slots, context-aware Inspector, companion, or detail); keeps `⌘/` for Help |
| Return to bot `Main chat` | `⌥⌘M` (or click pinned `Main chat`) | `g o` (or `Return` on `Main chat`) | Bot View (`direct_chat_allowed == true`) | Direct return to the bot's standing orchestrator thread from any selected task or Bot Config panel; **omitted** when `direct_chat_allowed == false`; preserves prior task scroll/follow state |
| Route / reroute Lead message bubble | Drag onto Project / sidebar worker, or `m` | `m` (focused bubble) | Lead `Main chat` | Manual override for hidden `InternalRoutingThread` routing receipt; idempotent via `command_id`; previews target provenance |
| Open Bot Config / Inspection | Header gear button / `⌥⌘,` | `C` | Bot View | Opens full per-bot configuration (`soul.md`, memory/Vault scopes, docs/mounts/glossaries, `OOS-28` harness/provider overrides, concurrency, delegation, schedules) |
| Open Inbox | Top-right Inbox icon / `g i` | `g i` | Global / Browse | Opens Inbox panel grouped by user choice (including Approvals) |
| Open Settings | Menu bar / `...` / `⌘,` | `g ,` | Global | Keeps Settings out of the sidebar |
| Switch Workspace (active Profile) | `⇧⌘W` | `g w` | Global / Browse | Updates `workspaces_by_host` without changing `profile_id` or `space_id` |
| Pin / unpin Favorite bot | Star / context menu | `F` | Sidebar / Bot row | Profile-wide bot-only Favorite tile (`Bot` name + `node` subtitle) |
| Move / assign task (status, bot, or slot) | `m` (or drag onto bot / `[ + ]` slot) | `m` | Browse-only | Opens unified Move / Assign picker with explicit **Workflow Status** and **Assignee (Bot / Slot)** sections; preserves run-start warning and `Esc` cancel; server decides per target section (`In progress` → start/queue; `Waiting` → wait/queue, never starting execution even if `In progress` slots are free) |
| Assign project to bot or team | Drag onto bot/team / `A` | `A` | Projects / Node Panel | Keyboard equivalent of project drag-and-drop; previews team/bot target |
| Compose | `e` | `e` | Thread or session | Focuses composer and restores draft for this exact target |
| Resume follow | `f` | `f` | Log viewer | Jumps to latest event and clears the new-event count |
| Quit | `⌘Q` | `q` | Workspace | Protects pending drafts & active `DesktopManaged` runs (Cancel focused); suppresses bare `q` in editors |
| Navigate items | `↑` / `↓` (`←` / `→` lanes) | `↑` / `↓` or `j` / `k` (`←`/`→`/`h`/`l` lanes) | Browse | Moves focus cursor without stealing drafts |
| Open / Activate | `Return` | `Return` | Browse | Opens selected row, expands group, or activates focused button |
| Traverse focus regions | `Tab` / `Shift-Tab` | `Tab` / `Shift-Tab` | Pane / Modal | Moves between Sidebar, Main, Inspector, and controls |
| Dismiss one layer | `Esc` | `Esc` | Layered | Closes modal → exits compose → pops detail/companion → clears active filter |
| Create item | `c` | `c` | Browse-only | Opens unified Create Issue sheet; suppressed inside any text editor, input, or IME composition |
| Switch List ↔ Board | `v` | `v` | Issues view | Applies inside Issues / List / Board view; preserves active filters and selected issue ID |
| Sync project tracker | `⇧⌘R` | `R` | Browse-only (Project / Issues / Issue Detail) | Invokes idempotent `sync_project` for externally bound projects; single-flight per project; suppressed inside editors/IME |
| Insert newline | `Return` | `Return` | Compose | Always inserts a newline in multi-line editors |
| Send / Submit compose | `⌘Return` | `Ctrl-G` | Compose | Submits reply/comment; preserves draft text on error/offline |
| Help / Keymap | `⌘/` | `?` | Global | Displays visible, context-filtered key help overlay |

**Optional `G <key>` browse chords** (mirroring Multica carry-over, disabled inside Compose/Modals): `g i` Inbox (incl. Approvals), `g a` Approvals view inside Inbox, `g c` Chat, `g d` Docs / Vaults, `g m` My Issues, `g t` All Issues, `g p` All Projects, `g s` Agents & Squads, `g u` Autopilot, `g o` Bot `Main chat` (orchestrator thread), `g w` Switch Workspace, `g ,` Settings.

**Keyboard access and focus return per pane:**

| Pane / Overlay | Enter via | Focus return on close / `Esc` |
|---|---|---|
| **Sidebar / Switcher** | `⌘B` / `Tab` (Desktop), `g` / `Tab` (TUI) | Selecting destination focuses Main; closing drawer/switcher restores invoking button or prior pane & row |
| **Main / Collection** | `Tab` or destination select | Restores saved selected ID and scroll offset per `(account_id, profile_id, local_node_id, workspace_id, object_id)` |
| **Inspector / Companion** | `⌥⌘B` / `Tab` / `Return` (Desktop), `i` / `Tab` / `Return` (TUI) | If Issue Detail replaced the **Issues companion** (Chat in Main), `Esc` / `< Back` restores the **Issues companion** (scroll and focused row). If opened from focused Board/List in **Main**, returns focus to the exact invoking row/card in **Main**. In **Bot View**, `< Back` or `Esc` (outside Compose/Modals) returns from a selected task or **Bot Config** to the previously active `Main chat` or task with row focus, draft, scroll, and log `follow` state intact |
| **Composer (`COMPOSE`)** | `e` / click | `Esc` exits compose without sending and focuses the enclosing thread/session |
| **Command Palette (`⌘K` / `:`)** | `⌘K` / `:` | `Esc` restores invoking control ID without changing selection |
| **Approval Review Sheet** | Explicit open from badge / Inbox / `⌘K` / `g a` | Pre-submit `Esc` defers & restores prior pane/draft untouched; post-submit `Esc` hides sheet while keeping pending lock |
| **Quit-with-active-runs Sheet** | `⌘Q` / `q` during active runs | Lands on **Cancel**; `Esc` cancels quit and restores prior focus |

### 5.3 Composition, IME, and Paste Protection

- During active IME pre-edit composition, **never** trigger single-key shortcuts (`c`, `m`, `v`, `j`, `k`, `g`, `q`, `Esc` dismissal of parent dialog) or submit forms on `Return`.
- Bracketed paste (Soma TUI) and clipboard paste (Soma Desktop) insert raw text into the editor without executing embedded newlines as `Send` or embedded characters as browse shortcuts.
- On network failure, timeout, or denied write, preserve the full draft text locally and surface an inline error distinguishing a **rejected write** (safe to edit and resend) from an **unknown outcome** (timeout / lost acknowledgement; reconcile before resending if the server lacks idempotent writes).

### 5.4 Accessibility Requirements

- **Soma Desktop:** Every interactive control exposes an accessible name, role, state (selected, expanded, checked, disabled, busy), and logical reading order matching visual layout (Toolbar → Sidebar → Main → Inspector → Modal). Every pointer action (drag-and-drop, hover preview, click badge) has a full keyboard equivalent.
- **Soma TUI:** Always render a compact contextual key bar on the bottom row showing the active mode's primary bindings (`? help`), plus explicit mode badges (`BROWSE`, `COMPOSE`, `FILTER`, `REVIEW`).

---

## 6. Surface Contracts

Every surface below obeys these **shared state rules** unless overridden inline:
- **Loading:** Non-blocking inline placeholder/skeleton matching final row geometry (no layout shift); focus stays in the pane.
- **Empty:** Single concise explanation of why the list is empty plus the primary recovery action (e.g., `Clear filters` or `Create issue`).
- **Denied (auth/ACL):** Explicit `Access denied` state naming the resource and missing permission (or indistinguishable `NotFound` where Engram's pre-retrieval oracle rules apply). Never infer permission from whether a button happens to be rendered; server/Synapse errors remain authoritative.
- **Offline / Disconnected:** Inline local-node banner showing last synced timestamp, read-only cached view where available, and explicit `Retry` / reconnect action. Pending mutations are **not** silently dropped or replayed without user visibility.
- **Retry:** Retries reads in place without disturbing focus, scroll, or unsent drafts. For writes, distinguish a **rejected write** (not applied; safe to retry) from an **unknown outcome** (timeout, disconnect, or lost acknowledgement). Attach and reuse a stable client operation ID (idempotency key) where `somad` supports it; otherwise reconcile the target state before allowing a resend, or clearly display that delivery is **unknown** rather than risking a duplicate write.

### 6.1 Sidebar

The wireframe-aligned sidebar (`OOS-45` / `Soma.pdf`) replaces the former 10-item static destination list on **both** Soma Desktop (`232 pt`) and Soma TUI (`22`-col sidebar / `g` switcher). Workspace switching remains reachable via `⇧⌘W` (Desktop), `g w` (TUI), `⌘K` / `:`, and the **Node Panel** header. **Settings** lives in the macOS menu bar / Windows-Linux `...` overflow menu / `⌘,` (`g ,` in TUI), never as a static sidebar row.

```text
macOS:   [● ● ●] [◧]                   [Inbox ▾]
Win/Lin: [◧] [...]                 [- □ ×] (right)
──────────────────────────────────────────────────────────
Favorites  (active Profile · any node · bots only)
  [ clara        ] [ dr-eggbot    ] [ (empty)      ]
  [ soma-local   ] [ acme-nas     ] [              ]
──────────────────────────────────────────────────────────
soma-local  (tap → Node Panel)   ws: oos ▾ (⇧⌘W / g w)
  kit                          △1  [1]
  ▾ Team folder (Soma Core) ⌄           (fold/unfold only)
      ☆ clara                           (lead; zero worker slots)
      vex                      △1  [0]
acme-nas    (tap → Node Panel)          [ONLINE]
  dr-eggbot                    [0]
──────────────────────────────────────────────────────────
Spaces:   ○   ☆   |   △                 (| separates Profiles)
```

- **Cross-node Favorites grid (bots only):** Tile grid at the top of the sidebar pinning **bots only** from **any node within the active Profile** (hard Profile isolation: Work and Personal bots never bleed across Profiles). Each tile displays `Bot` name + `node` subtitle. Empty grid slots stay unobtrusive; pinning/unpinning syncs over Synapse.
- **Node headers & Node Panel:** Below Favorites, bots and team folders group under **`node`** headers (local node + enrolled federated peers inside the active Space/Profile). **Tapping a `node` header** (or pressing `Return` on it) opens the **Node Panel**, which houses:
  1. **Bots in a grid up top** (with availability & workload chips)
  2. **Tasks + Projects + Autopilot** (node-owned recurring schedules & triggers; opening an individual bot also surfaces that bot's active schedules)
  3. **Documents / Vaults** (including **Shared Terminology / Glossaries**)
- **Bot rows & live workload chips:** Compact non-color chips beside each bot show `△N` (**waiting / attention count**, including pending Approvals) and `[M]` (**in-progress count**). In `NO_COLOR` / ASCII TUI modes, render `^N [M]` or `W:N R:M` text labels.
- **Team folders:** Tapping a `Team folder ⌄` row **strictly folds/unfolds** it (never navigates away). **`☆`** (`[lead]` in ASCII) marks the **lead bot** pinned at index 0 whenever visible.
- **Universal drag-and-drop onto bots (with keyboard parity):** Dragging a **task** onto a worker bot row (or `[ + ]` slot in the Auxiliary Panel) assigns/moves it to that worker via `assign_task_to_slot` with `target_section: "waiting" | "in_progress"` (`m` keyboard equivalent). Dragging a **task onto a Team Lead (`bot_role == "lead"`, Mode 3a or 3b) or Team Folder (`squad_id`, no `lead_bot_id` required)** uses `assign_task_to_slot` with **`target_section: "squad_intake"`** and viewer-scoped `expected_intake_revision` (from `list_team_assignments.squad_intake_revision`, keyed by `(profile_id, target_host_id, squad_id)`) to enter the squad's intake/assignment queue rather than a personal execution slot (leads carry zero personal worker execution slots; personal slot targets fail closed with `malformed`). Dragging a **project** onto a **worker bot** assigns it to that worker; dragging a project onto a **Team Lead or team folder (`squad_id`, works even when `visible_lead_bot_id` is `null`)** routes it into **squad intake** (`A` keyboard equivalent). Dragging a **Lead `Main chat` message bubble** onto a Project in the Lead Auxiliary Panel or onto a worker bot in the sidebar manually routes/overrides its `InternalRoutingThread` receipt (keyboard `m` equivalent). Every drop/keyboard dispatch previews target provenance and obeys server-side authorization; layout permission (`profile_layout:write`) grants zero dispatch authority.
- **Bottom Space icon rail:** Space icons sit along the bottom of the sidebar (`○ ☆ | △`) with a **vertical divider separating Profiles**. Non-color icon/monogram cues + accessible names distinguish every Space and Profile (`soma-clients.md` §4.4).

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Single native `232 pt` adaptive sidebar with vibrancy (opaque fallback), top-right **Inbox** icon, Favorites grid (bots only), node-grouped rows + fold-only `Team folder ⌄`, and bottom Profile-separated Space rail (`○ ☆ \| △`). No second icon rail; Settings in menu bar / `...` / `⌘,`. | `22`-col wide pane or `g` switcher mirroring the exact same order (Favorites, node headers, team folders, bottom Space rail cue), with `ws` + `soma@local` identifiable |
| Entry | Docked (`≥ 653 pt`) or overlay drawer via `⌘B` / toolbar button (`< 653 pt`) | `Tab` to sidebar (wide) or `g` / `:` navigation switcher (narrow) |
| Primary action | Tap **node** header → Node Panel; tap **bot** → bot view + active schedules + `Assigned tasks` Auxiliary Panel; tap **Team folder** → fold/unfold only; tap **Inbox** icon → Inbox panel; click Space rail icon → switch Space/Profile | Same via `↑`/`↓` (`j`/`k`) + `Return`, `h`/`l` fold, `g i` Inbox, `g w` workspace, `[/]` Space cycle |
| Exit / Focus return | Selecting a destination moves focus to Main; closing drawer returns focus to the triggering toolbar button | Same; `Esc` from narrow switcher returns to previous pane & row |
| Loading / Empty / Denied / Offline | Cached node/bot tree stays visible with offline badge if local or peer node drops; empty Favorites hides placeholder clutter with `+ Pin bot` hint; revoked tiles/counts purge immediately on `VisibilityRevoked` or Profile switch | Shared rules with `[OFFLINE]`, `W:N R:M`, and plain-text lead/pin labels |

### 6.2 Inbox

Opened from the **top-right Inbox icon** in the sidebar header (or `g i` / `⌘K`). Users choose how rows are grouped (e.g., by **issue**, **bot**, **node**, or **type**), and **Approvals** are grouped inside Inbox (also reflected in each bot's waiting `△` badge). Acknowledge only through the last displayed event. A later update keeps the group unread. While navigating, defer reordering behind `Show updates`. Unsubscribe changes future delivery independently of read state.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | `Inbox / Snoozed / Archived` tabs, user-selectable grouping (**Approvals** included as a group and reflected in bot `△` waiting badges), rows with change preview, timestamp, unread dot, and inline triage bar (Status, Assignee, Quick actions, `H` snooze w/ natural language, `E` archive, `D` done+archive, `U` read/unread, `⇧E` unsubscribe+archive, `Z` undo within 10s) | Grouped rows (`OOS-4 (3 updates)` / `[APPROVAL]`) with the same tabs, grouping toggle, and `H/E/D/U/Z` bindings; expand inline to inspect individual changes |
| Entry | Top-right **Inbox** icon button, `g i`, or `⌘K` jump | Navigation → `Inbox`, `g i`, or `:inbox` |
| Primary action | `Return` opens the grouped issue/approval detail preserving the Inbox anchor; explicit button/shortcut toggles read/unread | `Return` expands/opens grouped item; `u` / `r` toggles read/unread explicitly |
| Exit / Focus return | `Esc` or Back returns to the **exact same grouped row** and scroll offset | Same anchor restoration |
| Loading / Empty / Denied / Offline | Shared rules; empty state shows `All caught up`; never auto-mark read on cursor focus; pending Approvals show badge without stealing focus | Shared rules; plain `[UNREAD]` / `[APPROVAL]` markers and counts |

### 6.3 Projects

Reached from the **Node Panel** (`Tasks + Projects + Autopilot`), `g p`, or `⌘K`. **Project pins live inside Projects** (not as a top-level sidebar list). Users can assign a project to a bot or team by dragging it onto a bot/folder in the sidebar or pressing `A` (keyboard equivalent).

**Chat-first split view is the default on both Soma Desktop and Soma TUI:**
- **Main pane:** Private **Lead Agent Chat** (with optional scheduled *Check-in* clock, off by default, and running-issues strip).
- **Companion pane (right):** Shared **Issues List**, **Issues Board** (single lane with neighbor counts at `360 pt` / `42` cells), or **Overview** (description injected into runs, status, priority, dates, progress bar, resources including **Engram Vaults** and **Circle** policies, and newest-first Activity feed). Pressing `v` inside the **Issues companion** toggles List ↔ Board **in place inside the Companion pane** without displacing Chat.
- **Focused Board/List mode vs. companion toggle:** Explicitly expanding/opening **focused Board/List** (separate from pressing `v` in the companion) moves Board/List into the **Main** pane for full-width work. Opening an **Issue Detail** **replaces the companion pane** — **never requiring a fourth pane**. Closing Issue Detail with `Esc` / `< Back` restores the **Issues companion** (its scroll offset and focused row) when Chat is in Main, or returns focus to the invoking row/card in **Main** when opened from focused Board/List.
- **Narrow viewports:** Stack vertically / switch in place (`Chat | Issues | Overview`) with explicit `< Back` controls.
- **Preserved state:** Switching between `Chat`, `Issues` (List/Board), focused `Board/List`, and `Overview` preserves the active account's unsent **draft** (keyed by `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)`, including `profile_id` for Profile isolation and origin `host_id` for peer work), **selection**, **active filters**, and **scroll offset**. Switching Profiles (e.g., `Work` → `Personal` → `Work` with the same account, host, workspace, session, and thread) never leaks or overwrites either Profile's draft.
- **Progress formula:** `done / (total − closed)` rounded down (100% strictly means every in-scope issue is done). When `total − closed == 0`, omit progress rather than dividing by zero. Project status stays independent from issue statuses.
- **External tracker health strip (`TrackerHealth`):** When a project carries `tracker_binding` (`"external_trackers"` capability, [synapse.md](../protocol/synapse.md) §8.2), render a compact non-blocking header strip in `Issues` (Companion or focused Main) and `Overview`:
  - `online`: quiet `secondary` metadata (`GitHub · odonckers/soma · Synced 12s ago` + `Sync now` button / `⇧⌘R` / `R`).
  - `syncing`: `info` / `info_bg` (`[SYNCING]` in TUI), locking duplicate `Sync now` clicks for that `project_id` while keeping cached reads, navigation, and compose 100% responsive.
  - `rate_limited`: `warning` / `warning_bg` (`[RATE LIMITED until HH:MM]` in TUI), displaying the authoritative `retry_after_at` reset time and suppressing manual retry spam until reset while keeping cached board/list reads and local runs usable.
  - `offline`: `warning` / `warning_bg` (`[TRACKER OFFLINE]` in TUI), displaying `last_synced_at`, `pending_outbox_count` (when `write_mode == "offline_outbox"`), and explicit `Sync now` retry.
  - `auth_failed`: `danger` / `danger_bg` (`[TRACKER AUTH FAILED]` in TUI), naming `tracker:<alias>` and linking to `Settings → Infrastructure → Trackers` without exposing any secret prefix, file path, or raw token bytes.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | `≥ 1014 pt`: Sidebar · Chat (Main) · Issues (List or single-lane Board) or Overview (Companion). Pressing `v` in Companion toggles List ↔ Board beside Chat; entering focused Board/List moves it to Main. Issue Detail replaces Companion. `653–1013 pt`: Sidebar · in-place switcher w/ `< Back` | `120×36`: Sidebar (`22`) · Chat (Main, `54`) · Issues (List or 1-lane Board w/ neighbor counts) or Overview (Companion, `42`). Pressing `v` in Companion keeps Chat in Main; focused Board/List takes Main. Issue Detail replaces Companion. `< 120×36`: picker → stacked views w/ explicit `Esc` Back |
| Entry | Node Panel → `Projects`, `g p`, or `⌘K` | Navigation picker, `g p`, or `:project <name>` |
| Primary action | Message Lead Agent in Chat, toggle Issues (List/Board) or Overview in Companion, enter focused Board/List, or open an issue | Same via `Tab` (wide), `Chat \| Issues \| Overview` switcher, and `v` |
| Exit / Focus return | View state restores per `(account_id, profile_id, local_node_id, workspace_id, project_id)`; private drafts restore strictly per `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)`. `Esc` / `< Back` from Issue Detail restores the replaced Issues companion (or Main row if opened from focused Board/List) | Same |
| Loading / Empty / Denied / Offline | Shared rules; empty filtered Issues offers `Clear filters` as primary button | Shared rules with `[NO MATCHES] Clear filters (x)` |

### 6.4 Board and List

Show ID, title, status, assignee, priority, and due date in that order. Move trailing fields into detail as space contracts. In Soma Desktop use `280 pt` minimum lanes with `12 pt` gaps.

In Soma TUI measure the usable Collection/Main width `W` after allocating other panes, dividers, and any reserved gutters. Each lane needs at least `28` cells including its markers and padding. Separate adjacent lanes by `1` cell. Below `57` cells show only the selected lane with neighbor counts. At `57` cells two lanes fit (`28 + 1 + 28`). Show up to `floor((W + 1) / 29)` lanes in workflow order, keeping the selected lane visible. Shorten or omit neighbor names to keep counts visible.

In both clients, Left and Right retain the nearest row or focus an empty lane heading. A dropped card and `m` Move use the same review showing destination, assignee, peer provenance (if cross-node), and side effects. On revision conflict show the server state and require a new choice. Offer `Reveal` if a confirmed move takes the issue out of the current filter.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | List: virtualized rows (`32 pt` min height). Board: workflow-ordered lanes matching project config. Drag-and-drop AND equivalent `m` Move picker. Opens in Main; Issue Detail replaces Companion (max 3 panes) | List: table rows with ID, title, status, assignee. Board: adjacent lanes when `W ≥ 57`. Below `57` cells show one lane with neighbor counts, e.g. `← (2) \| [in_progress (1)] \| (0) →` (`122` cols → `56` usable = 1 lane; `123` cols → `57` usable = 2 lanes) |
| Entry | Project → Issues view, Views (`g m` / `g t`), or `v` toggle between List and Board | Same |
| Primary action | `Return` opens Issue detail (replacing Companion); drag or `m` moves selected issue to a target workflow status | `Return` opens Issue detail; `m` opens Move picker |
| Workflow & safety | Always render lanes in **project-defined workflow order** (never hard-coded alphabetical). Warn inline before a move/assignment triggers an agent run | Same order and explicit confirmation warning before a run-starting move |
| Exit / Focus return | Toggling `v` preserves active filters and selected issue ID; cancelling `m` returns focus to the same row/card | Same |
| Loading / Empty / Denied / Offline | Shared rules; empty lane displays valid drop/move target message | Shared rules |

### 6.5 Issue and Runs

Create opens a sheet or full editor (`c`) with project, optional parent and stage, title, description, status, and assignee. Require a title unless the server offers derivation. Show priority, labels, and dates under properties. Default to unassigned unless an explicit project default is shown. Distinguish `Save` from `Create and start`. Preview assignment and any dispatching mentions, including destination **Soma Node** provenance. A cross-host handoff shows both source and destination node and links the resulting issue on receipt.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Editable title/description/status/assignee, parent breadcrumb, ordered staged children (`stage N`), `All / Comments / Activity` timeline with threaded replies and **Resolve/Unresolve** folding, versioned **Deliverables**, inline **Wakeups** (step-bound `409 workflow_step_moved`), Quick Actions, `.soma/environments.toml` **Environments** panel, and collapsible **live run log** (`mono 12/18 pt`) inside the reusable Inspector (no nested modal window) | Stacked detail sections (header/metadata, description, parent & children, threads, wakeups, environments) with drill-down into threads and full-pane live log with explicit `[FOLLOW]` / `[PAUSED +N]` indicator |
| Entry | `Return` from Inbox, List, Board, Project Companion, or `⌘K` | `Return` from Inbox, List, Board, or `:OOS-4` |
| Primary action | Edit metadata (with run-start warning), reply in thread (`⌘Return`), resolve/unresolve thread, expand/inspect run log | Drill into section/thread, compose reply (`Ctrl-G`), open full-pane run log |
| Exit / Focus return | `Esc` exits editor first, then collapses inspector / pops detail back to source row with scroll intact | `Esc` exits compose → exits log/thread → pops back to source row |
| Loading / Empty / Denied / Offline | Shared rules; missing `engram` doc links render an inline `engram unavailable` badge without failing `somad` metadata | Shared rules |

#### Activity log and Waterfall Trace (OOS-50)

When `run_observability` is negotiated, an assigned task's active attempt opens in the **primary panel** as a Waterfall Trace. The compact Auxiliary log and ordinary Issue Detail log offer **Open trace** with return to the invoking row. An authorized inline routing receipt calls `resolve_routing_receipt_trace(receipt_id, routing_revision)` to open its specific bound hidden routing attempt on demand (preserving the chat anchor), showing explicit `no_run` when triage spawned no attempt and `revision_conflict` if rerouted mid-lookup — never substituting the shared thread's latest run. Opening a trace MUST NOT start, reroute or approve work. Keep the queued state and retry behavior below. Reset the entire trace on attempt change.

Use [SOMA-SPEC-OBSERVABILITY](../architecture/observability.md) for all values, search, paging and access checks. Keep authorized console lines available separately. Distinguish loading, no steps, partial capture, expired history, unavailable access and no search matches. Never reveal a protected project through an empty state. Apply §8.1 follow and reconnect behavior to the trace's own sequence.

**Desktop (GPUI).** Keep the run identity and status above a three-part strip. Use tabular numerals for durations and usage, secondary labels for the breakdown and the existing focus ring for actionable content.

1. **Duration** shows Total with Model and Tools below. Mark active estimates as live.
2. **Cost & tokens** shows USD, total tokens and % cached. Display each missing measure as `unreported`. Only reported zero renders as `$0.00`.
3. **Slowest step** shows the name, duration and jump action. Click or Return pauses follow, reveals and focuses the matching row with a textual **Slowest** badge. Disable the action until a timed step finishes. If filtered out, temporarily reveal the row with **Return to results** preserving the query and prior scroll position.

Place **Search this run** (`⌘F`) beside full-run chips for `N files +added/−removed`, `N commands`, `N steps` and kind/status filters. Present matching steps separately from totals. Search commands, inputs, results and published reasoning beyond loaded pages. Return moves to a hit, expands the matching field and scrolls to the highlighted range. Reject obsolete queries even when the attempt is unchanged.

Keep **Step | 0s … Total | At | Time** pinned above virtualized rows in start order. Indent child steps. Align horizontal bars to a shared scale using offset and duration divided by Total. Clamp to the track, use a hairline for subpixel spans and omit bars when Total is zero or timing unknown. Show start offset under At and elapsed duration under Time. Interleave published reasoning as wrapping text with timestamp. Announce kind, name, status, offset, duration and Slowest in reading order without relying on color or bar width.

Click or Return toggles one **inline** inspector directly beneath the step. Preserve its row anchor as results stream. Use equal **INPUT** and **RESULT** panes with selectable inert `mono 12/18 pt` text, separate **Copy** controls for displayed sanitized text and **Show all** for paged retrieval. Mark partial copies explicitly. Show inline retry on failed fetch. At less than two 240 pt text areas plus a 1 pt divider, stack fields, wrap the strip and move At/Time beneath the step label. Reflow at enlarged text sizes. Esc closes the inspector and restores step focus.

**TUI (Ratatui).** In trace browse focus, `/` searches, `s` jumps to Slowest, `j/k` or arrows move, Return toggles the inline drawer and `f` resumes follow. Tab traverses filters, fields, Copy and Show all. Return activates the focused control. Use explicit user-initiated copy only where a clipboard is available. Esc leaves search editing, then drawer or temporary reveal, then trace in reverse opening order. Text entry consumes printable shortcuts. Keep bar marks and the Slowest label legible in monochrome.

The following rows use one ASCII space between columns. Step includes the two marker cells from §4.3. At and Time are right-aligned. Use the remaining body rows for scrolling, keeping the focused step visible above its drawer. Reserve one line each for identity, search/filters and the column header, two for wrapping KPIs/chips and the bottom key bar on its own line. Cycle overflowing summary fields with Tab.

| Terminal | Trace region (1-based) | Step + gap + track + gap + At + gap + Time | Body rows | Inline drawer |
| --- | --- | --- | --- | --- |
| 120×36 (Modes 1 & 3a) | Main 24–77 | 22 + 1 + 14 + 1 + 8 + 1 + 7 = 54 | 30 | Stacked, 54 each |
| 120×36 (Modes 2 & 3b) | Detail 79–120 | 18 + 1 + 10 + 1 + 6 + 1 + 5 = 42 | 30 | Stacked, 42 each |
| 80×24 | 1–80 | 30 + 1 + 30 + 1 + 9 + 1 + 8 = 80 | 18 | 39 + divider + 40 |
| 60×16 | 1–60 | 24 + 1 + 18 + 1 + 8 + 1 + 7 = 60 | 10 | Stacked, 60 each |

ASCII row fixtures for a 50 s command starting 30 s into a 110 s run, in table order (Modes 2 & 3b abbreviates the badge to `!S` to fit the 18-cell `Step` column). Dots mark unused track cells.

```text
>*exec_command Slowest ...########...   +00:30     50s
>*exec_command !S  ...####... +00:30   50s
>*exec_command Slowest         ........##############........    +00:30      50s
>*exec_command Slowest   ....##########....   +00:30     50s
```

#### Bot View: Three Synapse-Driven Modes (`OOS-49`), `Main chat` (`OOS-48`), & Hidden Internal Routing Threads

Opening any bot enters **Bot View**, governed by Synapse capability `"profiles_spaces"` ([profiles-spaces.md](../architecture/profiles-spaces.md) §5). Layout mode, entry focus, execution slots, and drop behavior are driven strictly by **`bot_role: "worker" | "lead"`** and **`direct_chat_allowed: bool`**:

| `bot_role` | `direct_chat_allowed` | Layout Mode | Entry, Focus & Layout | Workload & Drop Behavior |
| --- | --- | --- | --- | --- |
| `"worker"` | `true` | **Mode 1 — Direct-Chat Worker** (`kit`) | `[Sidebar] \| [Primary: Main chat or task stream] \| [Right: Auxiliary + Tasks + Inspector]`. Focus lands in Main. | Personal `Waiting` / `In progress` / `Up next` with clickable/droppable `[ + ]` concurrency slots. |
| `"worker"` | `false` | **Mode 2 — No-Direct-Chat Worker** (`vex`) | **No `Main chat`, lookup, composer, or `⌥⌘M`/`g o` shortcut.** Master-detail: `[Sidebar] \| [List: Tasks & Auxiliary] \| [Detail: Selected task log/detail]`. Focus lands on list. | Personal `Waiting` / `In progress` / `Up next` with `[ + ]` slots; selection never starts work; server denies `main_thread` with `forbidden`. |
| `"lead"` | `true` | **Mode 3a — Chat-Enabled Team Lead** (`clara`) | Opens **`Main chat`** alongside specialized **Lead Auxiliary Panel** (`list_team_assignments` **Project Sets & Assignments**: compact `Blocked` / `Waiting` / `In progress` / `Review` groups in `360 pt` rail; **50/50 split** with full Kanban board at `>= 1280 pt` preserving `280 pt` lanes + `12 pt` gaps and horizontal scroll, or promoted Kanban in primary canvas at `< 1280 pt`). Focus lands in Main. | **Zero personal worker execution slots** (no personal `In progress` `[ + ]` slots). Task/project drops enter squad intake. Hidden `SessionKind::InternalRoutingThread` + inline routing receipts. |
| `"lead"` | `false` | **Mode 3b — No-Direct-Chat Team Lead** (`ops-lead`) | **No `Main chat`, lookup, composer, or `⌥⌘M`/`g o` shortcut.** Master-detail: `[Sidebar] \| [List: Project Sets & Assignments] \| [Detail: Selected project/task detail]`. Focus lands on list. | **Zero personal worker execution slots.** Drops enter squad intake. Selection never starts work; server denies `main_thread` with `forbidden`. |

1. **Fresh open = pinned `Main chat` (Modes 1 & 3a) or List pane (Modes 2 & 3b):**
   - For chat-enabled bots (`direct_chat_allowed == true`), opening a bot from the Sidebar, Favorites grid, Node Panel, or `⌘K` / `:` loads its standing **orchestrator thread** in the primary **Main** pane (discovered via bot-only `get_bot_inspector_snapshot` lookup with no `thread_id` required), pins **`Main chat`** at the **top of the Auxiliary Panel** (`360 pt` Desktop / `42`-col TUI), sets `aux_cursor_row = "main_chat"`, and places **keyboard focus in Main** across all breakpoints (toggling/entering Auxiliary via `Tab` / `⌥⌘B` / `i` lands on `aux_cursor_row`).
   - For no-direct-chat bots (`direct_chat_allowed == false`), clients MUST omit `Main chat`, `Main chat` lookup, composer, and `⌥⌘M` / `g o` shortcuts, placing initial focus directly on the Tasks / Project Sets list pane. Direct requests to `main_thread` are denied server-side with `ErrorFrame { code: "forbidden", retryable: false }`.
   - **Distinguish fresh open from resuming a view:** Resuming a view (`< Back` / `Esc`, modal close, resize across `1440 / 1280 / 1014 / 653 / 652 pt` or `120×36 / 80×24 / 60×16`, or transient reconnect within the same `profile_id`) restores the exact prior `bot_selection`, `aux_cursor_row`, `focus_pane` (falling back to Main/list if Auxiliary is hidden), primary-panel scroll offset, run-log `follow` / `[PAUSED +N]` state, and unsent `Main chat` or task-reply draft.
2. **Task selection takes over the primary/detail panel (never starts work):**
   - Below **`Main chat`** (or at the top of the list pane in Mode 2), **worker** bots list **`Assigned tasks`** in three ordered sections (`Waiting`, `In progress`, `Up next`). **Lead** bots display **`Project Sets & Assignments`** (`Blocked`, `Waiting`, `In progress`, `Review`) from `list_team_assignments` with zero personal worker execution slots.
   - Selecting any assigned task **switches the primary Main / detail pane** to that task's live **activity log / run stream**, including **queued `Up next` / `Waiting` tasks with no run yet** (rendered with an explicit `No active run yet — queued / waiting` header and task activity history). Each `task_id` maps directly to `issue_id`; if `somad` starts a run or retries with a new `run_id`, `BotInspector` emits `active_run_id` and the client **automatically attaches** the new live log stream keyed by dense **`(run_id, run_seq)`** (keeping the sparse event-envelope replay cursor `sequence` separate so contiguous envelope numbers never mask missing `run_seq` lines) without reselecting, discarding buffered lines from any superseded `run_id`.
   - **Selection never starts work.** Selecting `Main chat` (click, `Return`, or `⌥⌘M` / `g o` when chat-enabled) switches the primary pane back to the standing orchestrator thread, preserving the previously selected task's scroll and `follow` state.
   - **Ordinary Issue Detail navigation stays separate:** Opening an issue from Board, List, Inbox, or `⌘K` / `:` continues to use standard Issue Detail navigation (§6.5 above); inside Bot View's task takeover view, an explicit `Open full issue` action links to Issue Detail without conflating the two views.
3. **Hidden Internal Routing Threads (`SessionKind::InternalRoutingThread`), Two-Speed `intake_policy`, Two-Phase Model Selection, & Routing Receipts (Team Leads):**
   - Behind a chat-enabled Lead's `Main chat`, `somad` supports WAL-backed **`SessionKind::InternalRoutingThread`** threads **hidden from default sidebar and chat lists** so users can drop unstructured ideas, thoughts, and random text into `Main chat` without picking a project first.
   - Each internal thread is strictly context-gapped to **`(profile_id, project_id)`**, preserving Engram Vault, recall, terminology/glossary, and prompt isolation per project and honoring `ProfileVaultCeiling`. **Before a project is resolved** (e.g., `"maybe revisit this"` with no project selected or inferred), `somad` stores a WAL-backed **`pending_project`** intake entry (`internal_thread_id: null`, `project_id: null`, `intake_policy_applied: "triage_only"`) and loads **zero** project context. Only once resolved or manually bound via `reroute_routing_receipt` does it atomically bind one `(profile_id, project_id)` internal thread.
   - **Two-phase configurable harness/model selection (`OOS-28` extension):** Team Leads independently configure harness/provider/model for **`Main chat`** vs. **`InternalRoutingThread`** (and per-`(profile_id, lead_bot_id, project_id)` overrides persisted under `[profiles.<profile_slug>.bots.<lead_slug>.internal_routing_projects.<project_slug>]` so two Leads in the same project never collide): `Global → Profile → Per-bot (Lead Main chat) → Lead internal-thread default → Per-(profile_id, lead_bot_id, project_id) internal-thread override` (e.g., `Antigravity` for `clara`'s `Main chat`, `Opus` for `clara`'s `acme-core` thread, `Haiku` for `ops-lead`'s `acme-core` thread). Exposed in **Bot Config** and per-project routing settings via the separate **`"bot_harness_overrides"`** RPCs (`get_bot_harness_config` / `set_bot_harness_config` with optional `scope`, `model: Option<String>` on `BotProviderOverride` / `ProviderOverrideSummary`, `effective_model: Option<String>` on `BotHarnessConfigView`, `model: null` to clear model only, `clear_override: true` to clear the scoped override), strictly requiring Synapse §8.1 local-human authority and write-only `env_keys` redaction (layout-only permissions denied with `forbidden`).
   - **Two-speed `intake_policy`:** `project.intake_policy` overrides `lead.intake_policy`, which defaults to **`"triage_only"`**. Vague or unresolved inputs ALWAYS default to `"triage_only"`; **`"auto_dispatch"`** is permitted only for clear, authorized work after rechecking OBO and `ProfileVaultCeiling`.
   - **Glass-box inline routing receipt chip (`ADR-0009`):** Whenever an input is stored as `pending_project` or routed to an internal thread, project, or task, render a compact inline chip in `Main chat` (`[Pending project · triage_only | route (m)]` or `[→ Acme Core · triaged · inspect | reroute]`). Activating `inspect` opens the scoped internal thread; **dragging a message bubble onto a Project in the Lead Auxiliary Panel or onto a worker bot in the sidebar** (or pressing `m` on the focused message bubble) routes/reroutes idempotently via `command_id` and `expected_routing_revision` without duplicate dispatch.
   - **Revocation during outstanding receipt request:** On `ResyncFrame { reason: "visibility_revoked" }`, bump `client_fence_epoch`, drop stale replies, **immediately hide** unverified routing receipts and `list_team_assignments` rows/counts, revalidate before redisplay, and expose **zero unauthorized project names, IDs, or hidden counts**.
4. **Context-aware Auxiliary Panel Inspector (scoped to the active thread or task):**
   Below the pinned **`Main chat`** row and **`Assigned tasks`**, the Auxiliary Panel renders a compact, live-updating Inspector scoped strictly to the currently selected **`Main chat`** thread or **assigned task** (rejecting late/stale events stamped with a superseded selection generation):
   - **Cost & Token Usage:** Live token and cost breakdown for the active thread or task (plus bot/session rollup as context). **Explicitly distinguish unreported cost from zero:** when a harness/provider does not emit cost, render `Cost unavailable (provider-unreported)` — **never** `$0.00` — reserving `$0.00` strictly for an authoritative zero reported by the provider.
   - **Activity Log:** Compact, live-updating activity feed for the currently opened thread or task (event timestamp, summary, status chip; respects the `0 ms` no-animation rule).
   - **Next Up Items:** Queued **`Up next`** tasks for the bot in deterministic order.
   - **Delegation & Reach Graph:**
     - **Can talk to (Outbound):** Authorized bots, squads, and federated peers this bot is permitted to message or delegate to under the active Profile/Circle policy — **intersected with viewer visibility** (never leaking private identities or hidden counts).
     - **Delegated by (Inbound):** Visible active human and bot delegators currently delegating to this bot under active OBO authority or lead-bot hierarchy — **excluding private identities and hidden counts**.
   - **Active Autopilot Schedules:** Preserves the `OOS-45` contract surfacing the bot's own active Autopilot schedules inline.
   - **Revocation behavior:** On `ResyncFrame { reason: "visibility_revoked" }`, immediately hide unverified Inspector rows, delegation graph entries, and usage/activity caches, suspend sends, re-authorize under the active `profile_id` and `client_fence_epoch`, and selectively purge drafts only for confirmed-revoked targets ([profiles-spaces.md](../architecture/profiles-spaces.md) §5.2 & Trace C).
5. **Per-Bot Full Configuration & Inspection Access:**
   - Inside **Bot View**, a header settings/config control (gear button / `⌥⌘,` on Desktop, `C` on TUI) opens **Bot Config** cleanly in the primary pane (with `< Back` / `Esc` restoring the prior `Main chat` or task state) exposing full view and edit access for that bot:
     - **`soul.md`:** Persona / instructions file backed by Engram/XDG over Synapse (`"profiles_spaces"`).
     - **Memories / Vault scopes:** Read/write permissions and effective `actor ∩ delegator ∩ ProfileVaultCeiling` access under the active Profile/Circle (`"profiles_spaces"`).
     - **Documents / mounted directories / glossaries:** Accessible `mounted_dir` roots, `workspace_docs`, and admitted `terminology` glossaries (`"profiles_spaces"`).
     - **Remaining bot configuration:** Concurrency limits (`max_waiting` / `max_in_progress`), delegation permissions, and active Autopilot schedules (`"profiles_spaces"`).
     - **Harness / provider overrides (`OOS-28`):** Calls the **shipped `get_bot_harness_config` / `set_bot_harness_config` RPCs** (extended for Team Leads with optional `scope: "main_chat" | "internal_routing_default" | { "internal_routing_project": project_id }`) under separate capability **`"bot_harness_overrides"`** (Synapse §8.1 local-human gate & `env_keys`-only redaction). When `"bot_harness_overrides"` is absent, this section renders unavailable even if `"profiles_spaces"` is negotiated.
   - **Security invariant:** All mutations flow over **Synapse**, enforce existing authorization boundaries (`OOS-28` Synapse §8.1 local-human gate & `env_keys`-only redaction for provider overrides; Circle/Vault OBO ceilings; owner/admin gate for concurrency limits; `profile_layout:write` grants zero execution or dispatch authority), and persist back to standard committable XDG files (`ADR-0009`).

**Explicit `[ + ]` concurrency slots (preserved from `OOS-45`):**
- When a bot has a finite `max_waiting` or `max_in_progress` limit (served over Synapse), render unoccupied capacity as **clickable, droppable `[ + ]` boxes** matching the remaining slots — e.g., **1 occupied slot at limit `3` leaves `2` `[ + ]` targets**.
- Clicking an **`In progress` `[ + ]` box** opens the create/assign picker targeting a running slot; dragging a task onto it (or choosing an `In progress` slot via `m`) submits the assignment with the expected capacity revision.
- Clicking a **`Waiting` `[ + ]` box** (or dragging/assigning a task into `Waiting` via `m`) assigns the task to that bot in **`Waiting`** (awaiting input, dependency, or approval — does **not** start execution), with `somad` authoritatively validating `max_waiting` and routing to **`Up next`** if the slot filled concurrently.
- **Full capacity (`occupied >= limit`):** Render zero `[ + ]` boxes in that section and show a clear `Full (N/N)` indicator; dropping/assigning routes to **`Up next`** unless the server frees a slot.
- **Unlimited capacity (`limit == null` on the wire; key omitted in TOML):** Omit empty `[ + ]` slot boxes and render one compact `+ Assign / Add` action row instead of unbounded boxes.
- **Stale capacity / race:** Clients never assume a drop starts immediately. **`capacity_revision` tracks limit *configuration* (`max_waiting` / `max_in_progress`), NOT live slot occupancy.** When two clients race for the last slot under unchanged limits, **the server (`somad`) authoritatively decides** whether an assigned task **starts** in `In progress`, enters **`Waiting`**, or **queues** in `Up next` (`outcome: "queued_slot_full"`, returning updated counts — **not** `revision_conflict`). If the slot filled concurrently, show an inline notice (`Slot filled — queued in Up next`) without losing the task, starting a run, or resetting focus. `revision_conflict` fires only when an admin concurrently modified the bot's configured limits.

**Narrow-window & stacked behavior:**
- **Desktop `≥ 1014 pt` (3-pane docked):** Sidebar (`232`) + divider (`1`) + Main (`≥ 420`: `Main chat` / task run stream / Bot Config) + divider (`1`) + Auxiliary Panel (`360`: pinned `Main chat`, `Assigned tasks`, context-aware Inspector).
- **Desktop `653–1013 pt` (2-pane in-place):** Sidebar (`232`) + divider (`1`) + Main (`≥ 420`). Auxiliary Panel toggles in place via `⌥⌘B` (or `< Back` returns to `Main chat` / prior task), preserving focus, draft, scroll, and `follow` state.
- **Desktop `< 653 pt` (1-pane drawer):** Sidebar collapses into an overlay drawer (`⌘B`); Main fills full width with in-place Auxiliary / task / Bot Config switching and explicit `< Back`.
- **TUI `120×36` (3-pane wide):** Exact `22` / `54` / `42` layout with dividers at 1-based columns `23` and `78`.
- **TUI `80×24` (1-pane stack) & `60×16` (compact):** Primary pane displays `Main chat`, selected task stream, or Bot Config; `i` toggles the stacked Auxiliary Panel (`Main chat`, `Assigned tasks`, Inspector); `g o` returns directly to `Main chat`; `Esc` pops one layer preserving focus, draft, scroll, and `follow` state.

#### External Tracker Badges, Split Assignees, Conflict Drafts, and Manual Sync (`ADR-0010`)

When an issue belongs to an externally bound project (`external_ref != null` under Synapse capability `"external_trackers"`):

1. **External Issue Reference Badge & Verified Link (`external_ref`):**
   - Keep the Soma `IssueKey` (`GH-42`, `GL-42`, `OPS-1084`) as the canonical primary identifier across List, Board, Inbox, TUI columns, and `⌘K` / `:` Quick Find (`⌘K` / `:` MUST match both `GH-42` and `odonckers/soma#42` / `group/project#42`).
   - Beside `IssueKey` in Issue Detail (and optionally as trailing `meta` in wide List rows), Soma Desktop renders a `mono` (`12/18 pt`, `6 pt` radius) pill badge showing provider + `external_ref.display` (`odonckers/soma#42 ↗`, `group/project#42 ↗`, `#1084 ↗`); Soma TUI renders `[odonckers/soma#42]` (`[...]` in ASCII/no-color) with an explicit `Open / Copy upstream URL` action in the Issue action menu.
   - **URL scheme hygiene:** Clients MUST open external links exclusively when `external_ref.url` uses `https://` (or `http://` when `somad` explicitly reports an admin-configured `http://` tracker endpoint). Clients MUST disable external-open and render plain inert text if `url` is absent or uses any other scheme (`javascript:`, `data:`, `file:`, custom protocols).
2. **Split Human vs. Bot Assignee & Upstream-Noise Composer Banner:**
   - Render upstream `human_assignees` distinctly from Soma's local-overlay `bot_assignee` (e.g., `Agent: Kit (local overlay) · Upstream: odonckers`) so operators see that assigning `Kit` or `Soren` never consumes or requires an upstream GitHub/GitLab/Redmine user seat.
   - Directly above the issue comment composer, render the upstream visibility scope alongside audience:
     - Public external comment: `Posts upstream to GitLab · group/project#42`
     - Confidential/internal note (`visibility: "internal"`, only offered when `capabilities.private_notes == true`): `Internal note · Confidential on GitLab (hidden from public readers)`
     - When `capabilities.private_notes == false` (e.g., GitHub Issues), the `Internal note` toggle MUST be disabled with an explicit lock reason (`GitHub Issues has no private comments — posts are public to repo readers`) so confidential notes are never posted publicly by mistake.
   - Runs, live logs, worktrees, approvals, and wakeups carry an explicit `Local Soma overlay` indicator when `post_run_summary_comment == false` (Soma-quiet default).
3. **Conflict & Offline Draft Preservation (`revision_conflict` & `offline_outbox`):**
   - **Write-through rejection (`Unavailable` / `TimedOut`) & unknown create outcome:** Preserve the user's unsent title, description, comment draft, or status move target intact in local draft storage (`(account_id, profile_id, host_id, workspace_id, project_id, issue_id_or_command_id)`) and display an inline banner distinguishing a rejected write (safe to retry) from an unknown outcome (e.g., lost acknowledgement after `CreateIssue` or restart with an `in_flight` `ExternalCreateIntent`, where the client has no new `issue_id` yet). Unknown create outcomes MUST NOT offer a blind repost button; clients load pending intents via `list_create_intents`, reconcile via `sync_project` (matching the per-intent `correlation_marker`), and execute explicit operator choices over Synapse `resolve_create_intent` (`attach_existing`, `confirm_not_created_and_retry`, `discard`).
   - **Upstream `revision_conflict`:** Never overwrite concurrent upstream edits or discard the user's draft. Freeze the unsent draft in place and present an inline `CONFLICT` comparison (`Upstream latest` vs. `Your draft`) with three explicit keyboard-accessible choices (`Back` / `Keep draft editing` focused first): `Apply mine on latest` (re-submitting against the refreshed `revision`), `Discard draft & keep upstream`, and `Copy my draft`.
   - **Opt-in `offline_outbox` state (`sync_state`):** Queued local edits/comments render an explicit `warning` `[PENDING PUSH]` pill (`sync_state == "pending_push"`), never claim upstream delivery, and show `Run held until upstream confirms` if a transition awaits upstream flush; upstream flush conflicts render `danger` `[CONFLICT]` (`sync_state == "conflict"`) routing into the same comparison flow.
4. **Manual `Sync now` Interaction Contract:**
   - Invoking `Sync now` (header button, `⇧⌘R` in Desktop, `R` browse-only in TUI, or `⌘K` / `:sync`) sends `sync_project { command_id, project_id }` to local `somad`.
   - While in flight, lock only that project's `Sync now` trigger (`[SYNCING]`); never block switching views, reading cached issues, scrolling logs, or typing in composers.
   - Incoming `IssueUpdated` / `ProjectUpdated` stream deltas apply in place without resetting focus, selection, scroll anchor, or active drafts. Rate-limit or offline outcomes update the inline `TrackerHealth` strip—never modal error alerts.

### 6.6 Chat and Sessions

Key drafts by `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)` so typing an unsent draft in `Work` and opening `Personal` with the same account, host, workspace, session, and thread shows an empty composer, and switching back to `Work` restores the draft intact. Keep the recipient, reply parent, and **explicit audience label** directly above the composer (e.g., `Private 1:1 · Only you & <agent>`, `Project: soma · Private Lead Agent`, `Shared · circle:family`, or `Peer-tainted · <peer>`). Distinguish `sending`, `delivered`, `failed`, and `unknown receipt`. Offer retry only after confirming failure. Never copy text into another target or expose revoked content. For multi-human **Pairing Mode** group rooms (`"group_chat_pairing"`), see [group-chat-pairing.md](../architecture/group-chat-pairing.md) §6 for participant chip strips, oracle-free effective Vault badges, `expected_roster_revision` / `expected_settings_revision` stale-send confirmation guards, and `bound_roster_revision` approval cards.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Session list, live transcript (inline `html`/`mermaid` blocks, auto-folding tool steps), optional thread side/companion pane, `$skill` one-shot attachment *(no invented chat `/` commands in v1)*, **Steer vs. Queue** controls during active runs, chat wakeups strip, and multi-line compose box with audience label and persistent draft. No floating Quick Chat window (`⌘J`) in v1. | Session picker, scrollable transcript, and explicit `COMPOSE` mode (`Return` = newline, `Ctrl-G` = send) with audience label directly above the input |
| Entry | Bot row / active session, `g c`, Project default view, or `⌘K` | Navigation → `Chat`, `g c`, Project default view, or `:chat` |
| Primary action | Switch session, read/reply in thread, steer/queue during active runs, send message | Pick session, enter `COMPOSE`, send with `Ctrl-G` |
| Exit / Focus return | Switching targets saves current draft immediately and restores target's draft; `Esc` exits compose before leaving session | Same |
| Loading / Empty / Denied / Offline | Shared rules; rejected send preserves draft for resend, while a lost acknowledgement reuses the operation ID or reconciles before resending (showing unknown delivery if non-idempotent) | Shared rules |

### 6.7 Squads and Agents

Keep **Agent identity** (name, instructions, starters, skills, harness/model config) strictly distinct from **runtime health** (two separate badges: **Availability** from node heartbeat — `online / recently lost / offline / Unknown (offline)` — and **Workload** from runs — `working / queued / idle`).

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | `Agents · Squads · Skills` tabs. Roster rows show name, squad, hosting **Soma Node** (or peer provenance), Availability + Workload badges, declared capabilities, and On-Behalf-Of (`actor ∩ delegator`) effective-scope notice. Squad detail shows leader, `leader assigns` vs. `direct handoff` mode with loop guards, and `.squad` export/import. Skills show `SKILL.md` bundle & Context receipt. | Searchable roster list with `[ONLINE]` / `[OFFLINE]` / `[WORKING]` text badges; inspect full target details (host, availability, capabilities, scope) before confirming dispatch |
| Entry | Node Panel → Bots grid (or sidebar row), `g s`, or assignee picker | Navigation → `Agents & Squads`, `g s`, or `:squads` |
| Primary action | Inspect agent/squad/skill details; preview assignment impact (warns if assignment starts a run or crosses peer boundary) | Search, inspect target, confirm assignment/dispatch |
| Exit / Focus return | `Esc` returns to previous view or issue assignee field | Same |
| Loading / Empty / Denied / Offline | Shared rules; unreachable peer/node marks availability `Unknown (offline)` | Shared rules with `[OFFLINE]` |

### 6.8 Approvals

Enforce human-only approval (`BotCapTier::Approve`). For memory/document promotion and declassification gates (`HeldForPromotionApproval`), display the exact Markdown diff, **source vs. target audience delta** (newly exposed Circles), `subject_ids`, and `integrity_tier` per [authorization.md](../architecture/authorization.md) §4.4.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Review sheet (floating `10 pt` radius) displaying requester, provenance node, requested action, scope/audience delta, consequences, expiry countdown, and explicit Approve / Deny / Defer controls | Full-page review view displaying the exact same fields and explicit decision controls |
| Entry | Top-right **Inbox** icon (Approvals group), bot `△` waiting badge, `g a`, or `⌘K` — **never auto-steals focus mid-typing** | User opens from Inbox / queue (`g a` / `:approvals`) — **never steals focus mid-typing** |
| Initial focus | Always lands on a **neutral control** (e.g., `Defer / Close` or summary header), never on `Approve` or `Deny` | Same neutral initial focus |
| Primary action | Deliberate two-step confirmation with `Back` focused first (disables duplicate submission immediately while in flight) | Same |
| Exit / Focus return | **Before submission**, `Esc` defers without deciding and returns focus to the prior pane, draft, or editor untouched. **After submission** (request in flight), `Esc` only closes the sheet while preserving the pending locked state across dismissal and reopening until reconciled with `somad` | Same |
| Loading / Empty / Denied / Offline | Reconcile stale, expired, or disconnected decisions from `somad` before allowing another action. Expired approvals show read-only `[EXPIRED]` state with no active Approve button | Same |

### 6.9 Docs / Vaults

> *Proposal — no public Multica Workspace Docs or live co-editing screenshot.* Backed by **Engram** (`engram`) over Synapse (`engram-client`).

Accessed from the **Node Panel** → `Documents / Vaults` (or `g d` / `⌘K`). Pins the built-in **Terminology** typed collection (`kind = "terminology"`, [terminology.md](../architecture/terminology.md) §6) at the top—offering **Glossary List** (filterable by `glossary_tier`, Vault, and `concept_kind`), **Taxonomy Tree** (`is_a`/`part_of` hierarchy with admitted-only cycle diagnostics), and **Concept Neighborhood Companion** (`⌥⌘B` in Desktop; split at `120×36` and stacked at `80×24` in TUI) when `"engram_ontology_gateway"` is negotiated (gracefully degrading to flat v1 Glossary List otherwise)—above three document roots:
1. **Always-accessible Mounts** (`mounted_dir`) — local/shared filesystem Markdown trees mounted across workspaces (`read_only` clamped when configured).
2. **Workspace Docs** (`workspace_docs`) — hierarchical folders and versioned Markdown documents scoped strictly to the active `workspace_id`.
3. **Only me** — private documents and owner/agent mind views (`agent_mind` / owner-private).

**Security and access invariants:**
- Display **authorized audience** (Circle/principal badges) and **effective access** (`read`, `prime`, `write`, `admin`, or `read_only`) on every Vault, folder, and document header.
- Respect **Engram**'s server-enforced `actor ∩ delegator ∩ viewers ∩ workspace ∩ peer` intersection ([authorization.md](../architecture/authorization.md) §3.2). Clients never widen access or filter unauthorized records post-retrieval.
- **Narrow-by-default write-back & explicit promotion:** Automated agent capture lands in the narrowest `agent_mind` scope. Moving or publishing into a wider Vault requires the explicit human approval gate in §6.8.
- **Revoked-cache removal:** On `ResyncFrame { reason: VisibilityRevoked }` or `PolicyGeneration` invalidation, immediately purge cached document bodies, headings, search hits, and drafts referencing revoked records so zero revoked content remains visible.
- **Conflict handling:** Ship optimistic revision checks (`--base-revision`) with draft preservation and explicit diff/reload on conflict. Live multi-cursor Collab WebSocket co-editing is deferred from v1.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Sidebar tree (Mounts · Workspace Docs · Only me) · Markdown reader/editor (Main) · Heading outline / anchored quote comments / version history (Companion, `⌥⌘B`) | Tree · Rendered Markdown viewer (with `w` / `e` edit when permitted) · Outline/comments toggle |
| Entry | Node Panel → `Documents / Vaults` (incl. Terminology / Glossaries), `g d`, or `⌘K` | Navigation → `Docs / Vaults`, `g d`, or `:docs` |
| Primary action | Browse/edit Markdown, inspect effective access, open anchored comment thread, *Create issue* from checklist/selection, restore prior version | Browse/read Markdown, inspect effective access, edit with `--base-revision` check |
| Exit / Focus return | `Esc` exits editor → closes companion → returns to tree row with scroll intact | Same |
| Loading / Empty / Denied / Offline | Missing/unauthorized docs return indistinguishable `NotFound` (`engram`); unreachable Engram renders inline `engram unavailable` without breaking `somad` Issues or Chat | Same |

### 6.10 Views

Saved and built-in issue filters: `My Issues`, `Working`, `All Issues`, and custom `Saved Views` (`Only me` or `Workspace members`), supporting dynamic calendar date filters (`Today`, `Last 3 days`, `Last 7 days`). Shares exact Board/List parity (`v`), filters, and selection rules from §6.4.

### 6.11 Autopilot

Reached from the **Node Panel** (node-owned recurring schedules & triggers), `g u`, or `⌘K`. Opening an individual **bot** also surfaces that bot's active schedules inline. Two tabs: **Schedules & Webhooks** and **Issue Wakeups**.
- **Schedules & Webhooks:** Runbook editor, cron trigger with timezone + next-run preview, webhook trigger with payload filter & `Idempotency-Key` dedup, mode (*Create issue* or *Run only*), and **Run history** showing trigger source, timestamp, status, linked issue/run, skip/failure reason, and delivery replay.
- **Issue Wakeups:** Workspace-wide list of active issue/chat wakeups with step-binding status (`409 workflow_step_moved` if stale).

### 6.12 Settings (Account, Workspace, Infrastructure)

### 6.12 Settings (Account, Workspace, Infrastructure)

Accessed from the **macOS menu bar** (`⌘,`), the **Windows/Linux `...` overflow menu**, `g ,` (TUI), or `⌘K` / `:` — keeping the sidebar uncluttered. Three top-level sections inside Settings:

| Section | Pages | Notes |
|---|---|---|
| **Account** | Profile, Preferences, Shortcuts, Notifications | Shortcut remapping UI (`⌘/`, `⌥⌘B`, chords), inbox auto-archive rules |
| **Workspace** | General, Workflows, Labels, Properties, Quick Actions | Workspace settings on the local Soma Node; no SaaS Billing/Plans/Cloud PATs |
| **Infrastructure** | **Soma Nodes**, **Trackers**, **Circles**, **Vaults**, **Peer Grants**, **Tailscale Status** | Replaces Multica's single-server Daemon/Runtimes and Cloud Agents screens |

- **Soma Nodes:** Local node identity (`soma@local`), mode (`ExternalService` vs. `DesktopManaged`), binary/protocol version, transport (`Unix socket`), embedded/remote **Engram** status, declared harness adapters + concurrency caps, and lifecycle controls (attach/retry/restart — **never** offering to stop an `ExternalService`).
- **Trackers:** Redacted view of configured `[trackers.<alias>]` providers (`soma`, `github`, `gitlab`, `redmine`, `plugin`), bound projects, `auth_kind`, Keychain/`0600` secret reference readiness (never secret values or raw paths), negotiated `TrackerCapabilities` matrix chips (`native_threads`, `scoped_labels`, `custom_statuses`, `sub_issues`, `blocking_relations`, `private_notes`, `optimistic_lock`, `webhooks`), live `TrackerHealth` state/rate-limit window, and manual `Sync now`.
- **Circles:** Group membership DAG preview (`circle:owner`, `circle:family`, `circle:team-*`) and effective-tier summary.
- **Vaults:** Configured `mounted_dir` and `workspace_docs` roots, `read_only`, `max_classification`, `write_policy`, and `required_approver_circles`.
- **Peer Grants:** Enrolled federated peer nodes, pinned SPKI/Ed25519 digests, bilateral inbound/outbound grants, `expires_at`, `vault_ceiling`, and revocation status (`grant_revision` / `policy_generation`).
- **Tailscale Status:** Local host Tailscale state (`Connected`, `Logged out`, `Unavailable`), tailnet address, and reachability of federated peer nodes (zero hosted relay infrastructure).

---

## 7. Synapse Data Boundary and Capability Flags

Clients never reach directly into daemon storage or infer permissions locally. **Peer loss leaves local work completely usable.**

| Data / Concern | Authoritative Source | Missing-Capability / Degraded Handling |
|---|---|---|
| Local Soma Node lifecycle (`ExternalService` vs. `DesktopManaged`, protocol version, active-run count) | Local `somad` over Unix socket | Flag if version handshake or active-run count is absent; fail safe (warn on quit, never blindly spawn or kill) |
| Workspaces, ACL rejections, `policy_generation` | `somad` over `synapse` | Display explicit node status and server denial reason; never infer permissions from UI state alone |
| Projects, workflows, saved filters, issues, staged children, resolved threads, deliverables, wakeups | `somad` over `synapse` | If workflow metadata is unavailable, render read-only status text rather than inventing lane order |
| Live agent runs, event streams, sequence cursors, context receipts | `somad` over `synapse` | Flag if server lacks resumable cursor replay; show reconnect gap notice instead of claiming completeness |
| Approvals, expiry timestamps, idempotent decision state, promotion diff | `somad` over `synapse` | If decision idempotency or server-side expiry check is missing, block blind retry until reconciled |
| Chat Steer vs. Queue, audience labels, operation-ID idempotency | `somad` over `synapse` | If Steer/Queue or audience metadata is missing, label scope as `Unknown` and block blind resend on lost ack |
| Pairing Mode group rooms (`SessionKind::GroupRoom`, `RoomPresence`, capability `"group_chat_pairing"`) | `somad` over `synapse` | When capability `"group_chat_pairing"` is absent, hide multi-human room creation/presence controls cleanly; on `VisibilityRevoked`, immediately purge cached room transcripts, presence, and unsent drafts |
| Squads, agents, `.squad` packages, host availability, capabilities | `somad` over `synapse` | Display `Unknown (offline)` availability when heartbeat/capability data is absent |
| Autopilot run history & webhook delivery replay | `somad` over `synapse` | Render read-only schedule summary with `History unavailable` if replay endpoints are missing |
| Docs / Vaults (`mounted_dir`, `workspace_docs`, `--base-revision`, effective access, `VisibilityRevoked`) | `engram` over `synapse` | Flag `engram unavailable` inline on doc refs; keep `somad` Issues/Chat usable; purge cache on `VisibilityRevoked` |
| Shared Terminology & Lightweight Ontology (`lookup_term`, `list_terminology`, `upsert_term`, `"engram_terminology_gateway"`; proposed `get_concept_neighborhood`, `query_ontology_relations`, `project_ontology_slice`, `"engram_ontology_gateway"`) | `engram` via `somad` gateway over `synapse` | When `"engram_ontology_gateway"` is absent, gracefully degrade to flat v1 Glossary List; when `"engram_terminology_gateway"` is absent, hide or disable the pinned **Terminology** collection cleanly; on `VisibilityRevoked`, immediately purge cached definitions, neighborhoods, slices, and drafts |
| Circles, Peer Grants, Tailscale reachability | `somad` over `synapse` | Show read-only/unavailable indicator if introspection endpoint is missing; peer loss leaves local node usable |
| Waterfall, usage, step inspector and full-run search | `somad` over Synapse (`run_observability`) | Hide trace controls when unsupported. Keep separately authorized line logs. Fence all trace data on visibility loss (§6.5). |
| Favorites grid, Space rail order, Node Panel data, `bot_role`, `direct_chat_allowed`, workload counts (`waiting`/`in_progress`), worker concurrency limits (`max_waiting`/`max_in_progress`), `list_team_assignments`, slot dispatch, `Main chat` orchestrator binding (chat-enabled only), `SessionKind::InternalRoutingThread` routing receipts & `intake_policy`, task stream routing, thread/task cost & usage telemetry, compact activity log, delegation & reach graph (`can_talk_to` / `delegated_by`), and per-bot config | `somad` over `synapse` (`"profiles_spaces"`) & `engram` | When capability `"profiles_spaces"` is absent, fail closed (`UnsupportedCapability`) and hide Favorites/slot/inspector/routing editing; never keep client-only Favorites, cost totals, delegation edges, routing receipts, or limits; distinguish unreported cost from `$0.00`; purge/hide stale tiles, Inspector caches, routing receipts, assignments, delegation rows, and counts immediately on `VisibilityRevoked` or Profile switch |
| External Trackers (`external_ref`, `bot_assignee`, `tracker_health`, `sync_project`, capability `"external_trackers"`) | `somad` over `synapse` | When capability `"external_trackers"` is absent or `tracker_binding` is `None`, render standard built-in Soma project/issue chrome with zero external badges or `Sync now` controls; never talk directly to GitHub/GitLab/Redmine from clients |

---

## 8. Live Streaming, Reconnect, Local Node Lifecycle, and Approval Safety

### 8.1 Log Streaming and Reconnect

- **Tail-follow rule:** Auto-scroll follows new events **only when anchored at the tail**. Scrolling up by even one line freezes the viewport anchor and displays a `N new events` counter with an explicit `Jump to tail / Resume` (`f`) control (also resumes when manually scrolling back to the bottom).
- **Bounded history & batched redraws:** Cap in-memory retained log lines per run (evict oldest lines into a "load earlier" boundary) and coalesce incoming bursts into frame-aligned redraw batches so rapid output never starves input handling.
- **No per-event animation:** Individual log lines render immediately (`0 ms`).
- **Gap and duplicate reconciliation:** Track monotonically ordered event IDs / sequence numbers per run. On reconnect:
  1. Deduplicate replay by run and cursor, including events evicted from the visible buffer. Keep a detached reading viewport stable across eviction. Render output as inert text, including terminal control sequences.
  2. Detect missing sequence ranges and render an explicit inline gap indicator (`— N events unavailable —`) until backfilled.
- **Run vs. issue independence:** A run reaching `succeeded` or `failed` updates the run status badge only. It does **not** automatically alter issue status unless `somad` emits an authoritative issue-status update.

### 8.2 Approval Safety Invariants

1. **Zero focus theft:** An approval arriving while the user is typing in Compose, searching, or moving an issue triggers a non-intrusive badge/indicator only.
2. **Neutral landing:** Opening the review sheet/page focuses a neutral control, never `Approve` or `Deny`.
3. **Deliberate two-step confirmation:** Choosing `Approve` or `Deny` opens a summary with `Back` focused. Require separate navigation to `Confirm` and a fresh activation. Ignore repeat keys and double-click carryover. Revalidate host, acting identity, scope, revision, and expiry on submission.
4. **Single-flight submission:** Disable both `Approve` and `Deny` immediately upon submit until `somad` responds.
5. **Reconcile before retry:** On timeout, disconnect, `409 Conflict`, or expiry, refresh the authoritative approval record from `somad` before re-enabling any action.
6. **Safe dismissal:** **Before submission**, `Esc` defers without recording a decision. **After submission**, `Esc` only hides the review UI while keeping the request's pending locked state across dismissal and reopening until reconciled with the authoritative `somad` result (approved, denied, expired, or still pending).

### 8.3 Local Soma Node Attach and Lifecycle UX (Soma Desktop)

Soma Desktop **always** operates against a local **Soma Node** (`soma`) on the same machine and **never** connects directly to external nodes:

| State / Event | Behavior & UI Contract |
|---|---|
| **Healthy attach (`ExternalService`)** | On launch, probe the local `soma` Unix socket at `$XDG_RUNTIME_DIR/soma/somad.sock` (`0600` socket; when `XDG_RUNTIME_DIR` is unset on macOS, fallback runtime directory `~/.local/state/soma/run` is `0700` and socket is `0600`; never `~/Library/Application Support/Soma`, per `ADR-0009`; note current `apps/desktop/src/node.rs` still defaults to `~/.soma/run` pending alignment). If healthy and protocol-compatible, attach immediately without spawning a bundled node. Label the toolbar pill `External`. **Never stop an `ExternalService` on quit or restart.** |
| **Managed spawn (`DesktopManaged`)** | Spawn the bundled `soma` binary **only on confirmed absence** (socket missing or connection refused after checking stale PID/lock). Guard with a single-flight spawn lock so rapid retries never start duplicate nodes. Label the toolbar pill `Managed`. **Never** spawn on transient timeout, permission error, or version mismatch. |
| **Version-mismatch banner** | If an `ExternalService` responds with an incompatible protocol version, show a persistent non-blocking `warning` banner naming Client vs. Node versions. Keep compatible read-only inspection where safe, disable incompatible mutations, and offer `Copy upgrade command` / `Retry`. **Never** kill or replace the external service. |
| **Reconnect banner** | On unexpected local socket drop, show an inline `info` banner with last-synced timestamp, cached read-only state, and `Retry`. Reconnect probes the socket first and **never** spawns a duplicate node or silently replays queued mutations. |
| **Quit-with-active-runs prompt** | On `⌘Q` when `DesktopManaged` has active runs, present a `10 pt` sheet with **Cancel focused**. Show active run count/titles and explicit choices: `Cancel`, `Quit & keep node running` (default safe detach), and `Stop node & interrupt runs` (only when supported). On `ExternalService`, quitting detaches cleanly without stopping the node. |
| **Peer loss** | If a federated peer drops over Tailscale, mark that peer `Offline` and disable remote dispatch targets. All local node work (issues, chat, local Vaults) remains fully usable. |

### 8.4 iOS Phase Alignment (`OOS-19`)

Native iOS (`OOS-19`) reverses the local-node topology: **iOS always connects to an external Soma Node over Tailscale** (Rex-style, zero hosted relay infrastructure, no bundled node). The following visual and interaction invariants carry forward directly from this specification into `OOS-19`:

- **Scope & audience labels** directly above every composer and Vault/Doc header (`Private`, `Circle`, `Workspace`, `Peer-tainted`).
- **Draft isolation** keyed by `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)` with explicit unknown-receipt handling.
- **Accessible, color-independent status** (labels + symbols + unrounded WCAG 2.1 contrast `≥ 4.5:1` text, `≥ 3.0:1` essential graphics).
- **Neutral two-step approval** (zero focus theft, neutral landing, Back-first confirmation, single-flight lock through reconnect, human-only gate).
- **Server-enforced Engram/Vault access** and immediate cache purge on `VisibilityRevoked`.
- **Canonical navigation concepts** mapped to native iOS navigation (`Inbox`, `Approvals`, `Chat`, `Docs / Vaults`, `Projects`, `Agents & Squads`, `Autopilot`, `Settings`).

---

## 9. Worked Layouts (`OOS-4`)

The same issue (`OOS-4: Deep dive: Apple-grade native design & interaction spec for Soma Desktop (GPUI) and Soma TUI (Ratatui)`) is shown across all five target viewports below, reflecting the canonical navigation order and `soma@local` node badge.

### 9.1 Soma Desktop — `1440 × 900 pt` (3-pane docked)

```text
+------------------------------------------------------------------------------------------------------+
| [o o o] [Sidebar] [Inbox(2)] |  soma-local / oos  ·  kit                [⌘K] [Opt+Cmd+B] [Local Ext] |  48 pt toolbar
+-------------------+---+-------------------------------------------+---+------------------------------+
| Favorites (Work)  |   | Main Pane (846 pt)                        |   | Auxiliary Panel (360 pt)     |
| [clara][dr-eggbot]|   | Bot: kit [worker]  ·  Active schedules: 1 |   | Assigned tasks               |
| [local][acme-nas ]|   |-------------------------------------------|   |------------------------------|
|-------------------|   | > [in_progress]  (1/3)                    |   | Waiting (1/5)                |
| soma-local (Panel)|   |   OOS-4  Apple-grade native spec   kit    |   |  [Approval: promote note   ] |
|   ▾ Soma Core ⌄   |   |     [selected + focus ring]               |   |  [          +              ] |
|     ☆ clara       |   |                                           |   |  [          +              ] |
|     kit   △1 [1]  |   | v [adversarial_review] (0)                |   |  [          +              ] |
|     vex   △1 [0]  |   |   (drop or press m to move/assign)        |   |  [          +              ] |
| acme-nas   (Panel)|   |                                           |   |------------------------------|
|   dr-eggbot  [0]  |   | v [in_review] (0)                         |   | In progress (1/3)            |
|                   |   |   (drop or press m to move/assign)        |   |  [OOS-4  native design spec] |
|                   |   |                                           |   |  [          +              ] |
|                   |   |                                           |   |  [          +              ] |
|                   |   |                                           |   |------------------------------|
|-------------------|   |                                           |   | Up next (1)                  |
| Spaces: ○  ☆ | △  |   |                                           |   |  [OOS-40 desktop sidebar   ] |
+-------------------+---+-------------------------------------------+---+------------------------------+
Math: 232 (sidebar) + 1 (divider) + 846 (main) + 1 (divider) + 360 (auxiliary/inspector) = 1440 pt wide.
      48 (toolbar) + 852 (content) = 900 pt tall.
      3-pane minimum fit: 232 + 1 + 420 + 1 + 360 = 1014 pt.
```

*(Windows/Linux replaces `[o o o]` with `[Sidebar] [...]` overflow menu on the left and window controls `- □ ×` on the right; Settings lives in the macOS menu bar / `...` overflow / `⌘,`. Worker `kit` has `max_waiting = 5` (1 occupied → 4 `[ + ]` boxes) and `max_in_progress = 3` (1 occupied → 2 `[ + ]` boxes), matching `OOS-4` assigned to `kit`. Lead `clara` carries zero personal worker execution slots.)*

### 9.2 Soma Desktop — `800 × 600 pt` (2-pane in-place detail)

Because `800 < 1014 pt` (`232 + 1 + 420 + 1 + 360`), the docked Auxiliary Panel collapses and `OOS-4` opens **in place** inside the `567 pt` primary pane with a `< Back` control returning focus/scroll to the invoking row.

```text
+----------------------------------------------------------------------+
| [o o o] [Side][Inbox] | < Back  OOS-4  ·  kit         [⌘K]   [Local] |  48 pt toolbar
+-----------------+---+------------------------------------------------+
| Favorites (Work)|   | In-Place Detail (567 pt)                       |
| [clara][eggbot ]|   |------------------------------------------------|
| [local][nas    ]|   | OOS-4  Apple-grade native design spec          |
|-----------------|   | Status: in_progress   Assignee: kit            |
| soma-local (Pnl)|   | Active schedules: 1 (daily triage)             |
|   ▾ Soma Core ⌄ |   |------------------------------------------------|
|     ☆ clara     |   | Assigned tasks:                                |
|     kit  △1 [1] |   |   Waiting (1/5): 4 [ + ] slots                 |
|     vex  △1 [0] |   |   In progress (1/3): OOS-4, [ + ] [ + ]        |
| acme-nas  (Pnl) |   |   Up next (1): OOS-40                          |
|   dr-eggbot [0] |   |------------------------------------------------|
|-----------------|   | Activity Thread (2)  |  Run Log [FOLLOW]       |
| Spaces: ○ ☆ | △ |   | 15:34 Clara: PASS for triage                   |
+-----------------+---+------------------------------------------------+
Math: 232 (sidebar) + 1 (divider) + 567 (in-place detail) = 800 pt wide.
      48 (toolbar) + 552 (content) = 600 pt tall.
      2-pane minimum fit: 232 + 1 + 420 = 653 pt.
```

*(Below `653 pt` wide — e.g., `652 pt` — the `232 pt` sidebar collapses into an overlay drawer toggled via `⌘B` or toolbar button.)*

### 9.3 Soma TUI — `120 × 36` cells (3-pane wide)

Header, divider, and key bar lines are exact **120** display columns (`header` and `divider` split into exact `[22, 54, 42]`, `22 + 1 + 54 + 1 + 42 = 120`, dividers at 1-based cols **23** and **78**). Body rows split into **`[22, 54, ≤42]`**. Focus (`>`) sits at col 0 and selection (`*`) at col 1 inside the collection pane (`>*OOS-4`).

```text
Work / oos   [Inbox:2]| soma-local > kit [worker]  v:board  m:move           | Assigned tasks  kit              [BROWSE]
----------------------+------------------------------------------------------+------------------------------------------
Fav: clara@local      | in_progress (1/3)                                    | Waiting (1/5)
     eggbot@acme-nas  |>*OOS-4  Apple-grade native spec             kit      |  [Approval] promote note
----------------------|                                                      |  [ + ] Assign/drop waiting task
soma-local (Panel)    | adversarial_review (0)                               |  [ + ] Assign/drop waiting task
v Soma Core (fold)    |   (empty lane)                                       |  [ + ] Assign/drop waiting task
  ☆ clara [lead]      |                                                      |  [ + ] Assign/drop waiting task
    kit       W:1 R:1 | in_review (0)                                        | In progress (1/3)
    vex       W:1 R:0 |   (empty lane)                                       |  [OOS-4] Apple-grade native spec
acme-nas (Panel)      |                                                      |  [ + ] Assign or drop task
  dr-eggbot   W:0 R:0 | Active schedules: 1 (daily triage)                   |  [ + ] Assign or drop task
Spaces: o * | ^       |                                                      | Up next (1): [OOS-40] Desktop sidebar
:cmd  Tab:pane  g:nav  g w:ws  g i:inbox  m:move  A:assign-proj  i:aux  ?:help  q:quit                  [BROWSE | Local]
```

*(Middle panes expand vertically to fill all 36 rows; row 1 is the header and row 36 is the contextual key bar.)*

### 9.4 Soma TUI — `80 × 24` cells (1-pane stack)

Divider and bar lines are exact **80** display columns. Pressing `g` opens the switcher (Favorites, nodes, spaces, Inbox, workspace `g w`, Settings `g ,`); `Esc` restores focus to the exact prior row.

```text
Work/oos | < Nodes | OOS-4 [in_progress] | kit                          [BROWSE]
--------------------------------------------------------------------------------
Title:    Apple-grade native design & interaction spec
ID:       OOS-4     Node: soma-local     Active schedules: 1
Assigned: Waiting (1/5: 4 [ + ]) | In progress (1/3: 2 [ + ]) | Up next (OOS-40)

Summary:
  Canonical Phase 3 contract for Soma Desktop (GPUI) and Soma TUI (Ratatui).

Sections:
>*Thread (2)           - Latest: Clara (PASS for triage)
  Run Log [FOLLOW]     - 15:35 contrast checks PASS
  Inbox / Approvals(1) - Pending review (press g i / g a to open)
--------------------------------------------------------------------------------
:cmd  Esc:back  g:nav  g w:ws  m:move  A:assign  i:aux  ?:help   [80x24 | Local]
```

### 9.5 Soma TUI — `60 × 16` cells (compact)

Divider and bar lines are exact **60** display columns. Focus (`>`) sits at col 0 and selection (`*`) at col 1 (`>*Thread (2)`).

```text
Work/oos  OOS-4 [in_progress]  kit        [BROWSE | COMPACT]
------------------------------------------------------------
Apple-grade native design & interaction spec
Wait 1/5 (4 [+]) | In prog 1/3 (2 [+]) | Up next 1

>*Thread (2)        Latest: Clara triage PASS
  Run Log [FOLLOW]  15:35 contrast PASS
  Move / assign (m) next: adversarial_review
------------------------------------------------------------
:cmd Esc:back g:nav m:move i:aux ?:help              [60x16]
```

### 9.6 Bot View: Three Layout Modes (`OOS-49`) & `Main chat` → Task → `Main chat` (`OOS-48`)

All layouts below use the unified fixture from [profiles-spaces.md](../architecture/profiles-spaces.md) §2.3 (`Work / oos`): **`kit`** (`bot_role = "worker"`, `direct_chat_allowed = true`, `max_waiting = 5`, `max_in_progress = 3`), **`vex`** (`bot_role = "worker"`, `direct_chat_allowed = false`), and **`clara`** (`bot_role = "lead"`, `direct_chat_allowed = true`, **zero personal worker execution slots**).

#### Mode 1 — Direct-Chat Worker `kit`: Desktop `1014 pt` (`232 + 1 + 420 + 1 + 360`)

*(At `1280 pt`: `232+1+686+1+360`; at `1440×900`: `232+1+846+1+360`.)*

```text
Step 1: Fresh open (Main chat)
+-----------------------+---+----------------------------------------+---+----------------------------------+
| [o o o] [◧]  [Inbox2] |   | Main chat · kit [worker]  [⚙]  [⌥⌘B]   |   | Auxiliary Panel (360 pt)         |
| Fav: [clara][eggbot]  |   | Main Pane (420 pt)                     |   |----------------------------------|
|-----------------------|   |----------------------------------------|   |  * Main chat (pinned)            |
| soma-local (Panel)    |   | kit:   Ready for Acme Core tasks.      |   |----------------------------------|
|   ▾ Soma Core ⌄       |   | You:   Check OOS-4 progress.           |   | Assigned tasks                   |
|     ☆ clara           |   |                                        |   |   Waiting (1/5): Approval, 4[+]  |
|     kit      △1  [1]  |   | [Draft: preserved across switches]     |   |   In progress (1/3): OOS-4, 2[+] |
| acme-nas   (Panel)    |   |                                        |   |   Up next (1): OOS-40 (no run)   |
|   dr-eggbot      [0]  |   |                                        |   |----------------------------------|
|                       |   |                                        |   | Inspector: Main chat             |
|                       |   |                                        |   |   Cost: unavailable (unreported) |
|                       |   |                                        |   |   Activity: 2 thread updates     |
|                       |   |                                        |   |   Can talk to: clara, eggbot     |
|                       |   |                                        |   |   Delegated by: Owen (OBO)       |
|-----------------------|   |                                        |   |   Schedules: 1 (daily triage)    |
| Spaces:  ○  ☆  |  △   |   |                                        |   |                                  |
+-----------------------+---+----------------------------------------+---+----------------------------------+

Step 2: Select OOS-4 (Task takeover — Main shows run stream; Inspector re-scopes to OOS-4)
  Main Pane (420 pt):   < Back  OOS-4 · Run stream [FOLLOW]  [Open full issue]   (selection never starts work)
                        15:34 tool: read docs/design/soma-clients.md
                        15:35 test: check_docs.py PASS
  Auxiliary (360 pt):   [ Main chat (pinned) ]   >* OOS-4 (In progress 1/3)   |   Inspector: OOS-4
                        Cost: $0.14 (18.2k in / 4.1k out) · Activity: 4 events · Next up: OOS-40
                        Can talk to: clara, dr-eggbot · Delegated by: Owen (OBO) · Schedules: 1

Step 3: Press ⌥⌘M (or click pinned Main chat) → returns to Step 1
  Restores Main chat draft, scroll offset, and OOS-4's saved run-log follow state.
```

#### Mode 2 — No-Direct-Chat Master-Detail `vex`: Desktop `1014 pt` (`232 + 1 + 360 + 1 + 420`)

*(No `Main chat`, lookup, composer, or `⌥⌘M`/`g o` shortcut; content panes reverse to list → detail. At `1280 pt`: `232+1+360+1+686`; at `1440×900`: `232+1+360+1+846`. Mode 3b Lead `ops-lead` uses the same layout with `Project Sets & Assignments` in the `360 pt` list pane.)*

```text
+-----------------------+---+----------------------------------+---+----------------------------------------+
| [o o o] [◧]  [Inbox2] |   | Tasks: vex [worker · no-chat]    |   | OOS-41 · Queued [no active run]        |
| Fav: [clara][eggbot]  |   | List Pane (360 pt, initial focus)|   | Detail Pane (420 pt; no composer)      |
|-----------------------|   |----------------------------------|   |----------------------------------------|
| soma-local (Panel)    |   | Waiting (1/3):                   |   | No active run yet — queued / waiting.  |
|   ▾ Soma Core ⌄       |   |   Approval: audit note           |   | Activity: queued under Soma Core.      |
|     ☆ clara           |   |   [ + ]  [ + ]                   |   | (Selection never starts work;          |
|     vex      △1  [0]  |   | In progress (0/2): [ + ]  [ + ]  |   |  Main chat denied server-side)         |
| Spaces:  ○  ☆  |  △   |   | Up next (1): >* OOS-41 (no run)  |   | [Open full issue]  [⚙ Bot Config]      |
+-----------------------+---+----------------------------------+---+----------------------------------------+
```

#### Mode 3a — Team Lead `clara` (`direct_chat_allowed == true`): 50/50 Kanban Split at `1440×900` / `1280 pt`

*(Zero personal worker execution slots; task/project drops enter squad intake. At `1440×900`: `232+1+603+1+603 = 1440 pt`; at `1280 pt`: `232+1+523+1+523 = 1280 pt`, preserving `280 pt` lanes + `12 pt` gaps with horizontal scrolling. At `1014 pt`: `232+1+420+1+360`, rendering Project Sets as compact status-grouped lists — `Blocked` / `Waiting` / `In progress` / `Review` — and promoting the Kanban board into the `420 pt` primary canvas on select/expand.)*

```text
+-----------------------+---+----------------------------------------+---+----------------------------------+
| [o o o] [◧]  [Inbox2] |   | Main chat · clara [lead]   [⚙] [Split] |   | Project Sets & Kanban (603@1440) |
| Fav: [clara][eggbot]  |   | (603 pt @1440 / 523 pt @1280)          |   | (280pt lanes + 12pt gap, hscroll)|
|-----------------------|   |----------------------------------------|   |----------------------------------|
| soma-local (Panel)    |   | You: "idea: tighten receipt fencing"   |   | Acme Core (intake: triage_only)  |
|   ▾ Soma Core ⌄       |   |  [→ Acme Core · triaged · inspect|m]   |   |  [Blocked (0)]  | [Waiting (1)]  |
|     ☆ clara           |   | clara: Logged in internal thread.      |   |  [In prog (1)]  | [Review  (1)]  |
|     kit      △1  [1]  |   | (Drag bubble -> Project or worker bot) |   |   OOS-49 (kit)  |  OOS-48 (vex)  |
|     vex      △1  [0]  |   |                                        |   |                                  |
| Spaces:  ○  ☆  |  △   |   | [Draft: preserved per profile_id]      |   | (Zero personal worker [+] slots) |
+-----------------------+---+----------------------------------------+---+----------------------------------+
```

#### Desktop `653 pt` (2-pane in-place: `232 + 1 + 420`) & `652 pt` (1-pane drawer)

- **`653 pt` (`232 + 1 + 420`):** Sidebar remains docked; Main (`420 pt`) shows **`Main chat`** on fresh open for chat-enabled bots (`[⚙]` Bot Config, `[⌥⌘B]` Auxiliary Panel), or the **Tasks / Project Sets list** for Mode 2 (`direct_chat_allowed == false`). Pressing `⌥⌘B` swaps the `420 pt` pane to the Auxiliary Panel / Project Sets (selecting/expanding a project promotes Kanban into the `420 pt` pane). Selecting a task swaps Main to its live run stream with `< Back`. Pressing `⌥⌘M` (chat-enabled only) returns straight to `Main chat`, restoring focus, draft, scroll, and `follow` state.
- **`652 pt` (drawer):** Below `653 pt`, the `232 pt` Sidebar collapses into an overlay drawer (`⌘B`). Full `652 pt` width hosts the active mode with in-place Auxiliary / Kanban / detail switching and explicit `< Back`.

#### Soma TUI — `120 × 36` (`22 / 54 / 42`, dividers at cols `23` and `78`)

```text
Work / oos   [Inbox:2]| Main chat > kit [worker]  [C:cfg] [g o:main] [BROWSE]| Auxiliary: kit                      [AUX]
----------------------+------------------------------------------------------+------------------------------------------
Fav: clara@local      | kit:   Ready for Acme Core tasks.                    |  *Main chat (pinned orchestrator)
     eggbot@acme-nas  | You:   Check OOS-4 progress.                         | -----------------------------------------
----------------------|                                                      | Assigned tasks
soma-local (Panel)    | [Switch to OOS-4 -> live run stream in this pane]    |   Waiting (1/5): Approval, 4 [+]
v Soma Core (fold)    | [Switch to OOS-40 -> queued, no active run yet]      |   In progress (1/3): OOS-4, 2 [+]
  ☆ clara [lead]      | [Press g o -> return to Main chat, keep draft]       |   Up next (1): OOS-40
    kit       W:1 R:1 |                                                      | -----------------------------------------
    vex       W:1 R:0 | [Draft: preserved across chat <-> task <-> chat]     | Inspector: Main chat
acme-nas (Panel)      |                                                      |   Cost: unavailable (unreported)
  dr-eggbot   W:0 R:0 |                                                      |   Talk to: clara, dr-eggbot
Spaces: o * | ^       |                                                      |   By: Owen (OBO) | Sched: 1
:cmd  Tab:pane  g o:main  i:aux  C:cfg  m:move  A:assign  ?:help  q:quit                                [120x36 | Local]
```

*(In Mode 2 master-detail at `120×36`, dividers stay fixed at columns `23` and `78` (`22+1+54+1+42`): sidebar `22` | Tasks/Assignments list `54` | selected task/project detail `42` — omitting `Main chat`, composer, and `g o`. Activating `OOS-4` in Mode 1 replaces the `54`-col Main pane with `OOS-4`'s live run stream (`[FOLLOW]` / `[PAUSED +N]`) and re-scopes the `42`-col Inspector to `OOS-4` (`Cost: $0.14`). Activating `OOS-40` shows `No active run yet — queued` without starting work.)*

#### Soma TUI — `80 × 24` (1-pane stack) & `60 × 16` (compact)

```text
soma-local/oos | Main chat: kit [worker] | [C:cfg] [i:aux]              [BROWSE]
--------------------------------------------------------------------------------
View: Main chat (Step 1)  ->  i / select OOS-4 (Step 2)  ->  g o (Step 3)
Cost: unavailable (unreported)  |  Sched: 1  |  Can talk to: clara, dr-eggbot
Delegated by: Owen (OBO)        |  Wait 1/5 (4 [+]) | InProg 1/3 (2 [+])
--------------------------------------------------------------------------------
kit:   Ready for Acme Core tasks.
You:   Check OOS-4 progress.
[Draft preserved across chat <-> task <-> chat & resize]
--------------------------------------------------------------------------------
:cmd  g o:main  i:aux  C:cfg  Esc:back  m:move  ?:help           [80x24 | Local]
```

```text
kit [worker]  Main chat  [C:cfg] [i:aux]           [COMPACT]
------------------------------------------------------------
Chat -> OOS-4 (stream) -> g o:Main chat
Cost: unreported | Wait 1/5 | Prog 1/3 | UpNext 1
 *Main chat  (Return/g o)   OOS-4 [RUN]   OOS-40 [QUEUED]
Can talk to: clara, eggbot | By: Owen (OBO) | Sched: 1
------------------------------------------------------------
:cmd g o:main i:aux C:cfg Esc:back ?:help            [60x16]
```

---

## 10. Phase 3 Walkthrough and Verification Matrix

### 10.1 Repeatable Walkthrough (Run on Both Soma Desktop and Soma TUI)

1. **Grouped notification:** Open `Inbox`, confirm multiple updates for one issue are grouped into one row with an unread marker. Toggle read/unread explicitly, open the issue, then press `Esc`/Back.
   - *Assert:* Focus and scroll return to the exact same grouped Inbox row; no unrelated row was marked read.
2. **Project Chat-first → Companion toggle → Focused Board/List switch:** Open project `soma`. Confirm **private Lead Agent Chat** opens in the Main pane with shared **Issues** (List/Board) or **Overview** alongside (never a 4th pane). Type a partial draft in Chat, focus the **Issues companion**, and press `v` to toggle List ↔ Board **beside Chat**. Then explicitly **enter focused Board/List** in Main, apply a filter, select a staged child issue, and press `v` again.
   - *Assert:* Pressing `v` inside the companion toggles List ↔ Board in place (single lane with neighbor counts in the `42`-cell TUI companion) without displacing Chat. In focused Board/List, lanes follow project-defined workflow order, and active filter and selected child ID remain selected across the switch. Opening Issue Detail from the companion and pressing `Esc` / `< Back` restores the replaced **Issues companion** (scroll and focused row); opening from focused Board/List returns to **Main**. Returning to Chat preserves the active account's unsent draft and scroll offset.
   - **Soma TUI at `120×36`** — Test both transitions with the inspector/companion open: first press `v` inside the `42`-cell Issues companion beside Chat (single lane with neighbor counts, Chat stays in Main), then enter focused Issues in Main and switch List → Board with the inspector open. Verify the same selected child and active filter, one lane with neighbor counts in the 54-cell Collection, and both dividers fixed at columns 23 and 78 (one-based). The sidebar and inspector remain 22 and 42 cells wide. With two or more workflow statuses and no reserved gutters, resize to `122×36` then `123×36`. Expect one lane at 56 cells and two at 57.
3. **Move selected child:** Press `m` (or drag in Soma Desktop) on the selected child toward a status that triggers a run.
   - *Assert:* A run-start warning appears before committing; cancelling with `Esc` causes zero unintended dispatches.
4. **Live run log & scroll-back:** Start or inspect a live run log at the tail (`[FOLLOW]`). Scroll up by ≥ 3 lines while new events arrive.
   - *Assert:* Viewport anchor stays frozen; new-event counter increments; individual log lines do not animate; explicit resume (`f`) returns to tail and clears the counter.
5. **Reconnect with duplicate events:** Drop and restore the daemon stream while replaying 2 already-seen event IDs and omitting 1 sequence number.
   - *Assert:* Duplicate events are deduplicated (zero duplicate rows); the missing range displays an inline gap indicator; run completion does not silently change issue status.
6. **Draft preservation, audience label & lost-ack send:** Open `Chat`, verify the audience label above the composer, type a multi-line reply (`Return` inserts newline), fail the send or switch to another session and switch back. Then simulate a send whose server write succeeds while its acknowledgement is lost.
   - *Assert:* Draft text is preserved intact across target switches and rejected writes; `⌘Return` (Soma Desktop) or `Ctrl-G` (Soma TUI) is required to send; the lost-acknowledgement scenario yields **exactly one** delivered message (via operation-ID retry or reconciliation/unknown-delivery notice).
7. **Docs / Vaults access & revocation purge:** Open `Docs / Vaults`, inspect an entry under **Always-accessible Mounts**, **Workspace Docs**, and **Only me**. Confirm authorized audience and effective access badges render. Trigger `VisibilityRevoked` for the active doc.
   - *Assert:* Cached doc content, outline, and drafts referencing the revoked doc are purged immediately; unauthorized access returns `NotFound`.
8. **Squad inspection:** Open `Agents & Squads`, search and inspect an agent/squad's hosting node, Availability/Workload badges, and capabilities without dispatching.
   - *Assert:* Preview clearly identifies the target and causes zero unintended dispatches.
9. **Approval flow (expired, valid, and delayed acknowledgement):** While typing in Chat, have an approval arrive. Open it explicitly: first inspect an expired approval, then open a valid approval, dismiss once with `Esc` before submitting, reopen, and submit via the two-step confirmation (double-clicking/double-pressing rapidly). Also test pressing `Esc` **after** submission while `somad`'s acknowledgement is delayed.
   - *Assert:* Arrival never steals focus from Chat; initial focus lands on a neutral control; confirmation lands on `Back`; expired approval cannot be approved; pre-submit `Esc` defers without deciding; post-submit `Esc` keeps the pending locked state across dismissal/reopening until reconciled; rapid double submission results in **exactly one** accepted decision reconciled from `somad`.
10. **Local Soma Node lifecycle (Soma Desktop):** Test launching with an existing healthy `ExternalService`, confirmed absence (`DesktopManaged`), version mismatch, unexpected disconnect/reconnect, and `⌘Q` with active runs.
    - *Assert:* Existing healthy node is never duplicated or stopped; mismatch shows warning banner without killing the node; reconnect does not spawn a duplicate or replay mutations; quit prompt lands on **Cancel**.
11. **External tracker projection, conflict draft, and `Sync now` (`ADR-0010`):** Open an externally bound project (`GH-*` or `GL-*`). Verify `external_ref` badge (`odonckers/soma#42` / `group/project#42`), split `bot_assignee` vs. upstream `human_assignees`, composer upstream-destination banner (including disabled `Internal note` lock on GitHub vs. enabled confidential note on GitLab), and non-disruptive `Sync now` (`⇧⌘R` / `R`) while typing a draft. Simulate `rate_limited`, `offline`, a `revision_conflict` edit, and a malformed `javascript:` `external_ref.url`.
    - *Assert:* `Sync now` locks single-flight `[SYNCING]` without stealing focus or resetting scroll/drafts; `rate_limited` shows `retry_after_at` inline without modal popups; `revision_conflict` preserves the full user draft alongside refreshed upstream state; `javascript:` URL is rendered inert and never opened.

12. **Wireframe shell, Node Panel, Favorites, and Auxiliary Panel slots (`OOS-45` / `OOS-40`):** Open the top-right **Inbox** icon (verify Approvals grouped inside Inbox and reflected in bot waiting `△` badges), open **Settings** via menu bar / `...` / `⌘,` (`g ,` in TUI), pin a peer bot in **Favorites** (verify `Bot` + `node` subtitle within active Profile only; switch Profile and verify zero bleed), tap a **node** header to open **Node Panel** (bots grid, Tasks + Projects + Autopilot, Documents / Vaults incl. glossaries), tap a `Team folder ⌄` (verify fold/unfold only with `☆` lead pinned first), and inspect **Assigned tasks** (`Waiting`, `In progress` with 1 occupied + 2 `[ + ]` slots at limit `3`, `Up next`). Test full capacity (no `[ + ]` boxes), unlimited capacity (single `+ Assign` action), and stale capacity race (`somad` decides per target section: `In progress` → start or queue; `Waiting` → wait or queue without starting execution, even if `In progress` slots are free — e.g., `4/5` waiting & `1/3` running yields `5/5` waiting & `1/3` running, or queues in `Up next` if the last Waiting slot filled concurrently). Verify keyboard equivalents (`m` task assign/move, `A` project assign to bot/team). *(Runtime captures belong to `OOS-40`.)*

13. **Bot Orchestrator Thread (`Main chat`), Task Takeover, Context-Aware Inspector & Bot Config (`OOS-48`):**
    - *Fresh open vs. resume:* Click worker **`kit`** (fresh open → pinned `Main chat` selected in Auxiliary Panel and rendered in Main). Type an unsent draft in `Main chat`. Select `OOS-4` (active run) → Main switches to `OOS-4`'s live run stream, Inspector re-scopes to `OOS-4`. Select `OOS-40` (queued, no run) → Main shows `No active run yet — queued`, **starting zero work**. Press `⌥⌘M` / `g o` (direct return) → returns to `Main chat` with draft intact. Resize `1014 → 653 → 652 → 1014 pt` (TUI `120×36 → 80×24 → 60×16 → 120×36`) → restores exact `bot_selection`, row focus, scroll, and `follow` state.
    - *Delayed / late events after switch:* Switch `Main chat` → `OOS-4` while a usage/activity event for `Main chat` is in flight; confirm the late event (stale `selection_generation`) is rejected and does not overwrite `OOS-4`'s Inspector. Verify provider-unreported cost displays `Cost unavailable (provider-unreported)` rather than `$0.00`.
    - *Profile switch & mid-stream revocation:* Switch `Work → Personal → Work` → confirm zero bleed of `Main chat` drafts, Inspector usage, or delegation edges. Emit `ResyncFrame { reason: "visibility_revoked" }` mid-stream while viewing `dr-eggbot` in `Can talk to` / `Delegated by` → confirm immediate hiding, fresh authorization under `client_fence_epoch`, removal of private/revoked identities and hidden counts, and selective draft purge only for confirmed-revoked targets.
    - *Per-bot config:* Open Bot Config (header gear / `⌥⌘,` / `C`), inspect `soul.md`, memory/Vault scopes, documents/mounts/glossaries, `OOS-28` overrides (verify redacted `env_keys` and local-human gate), concurrency limits, delegation permissions, and active schedules; press `< Back` / `Esc` to restore the prior `Main chat` or task view. *(Runtime captures belong to `OOS-40`.)*

14. **Three Bot View Layout Modes & Hidden Internal Routing Threads (`OOS-49`):**
    - *All four `(bot_role, direct_chat_allowed)` combinations:* Open `kit` (`("worker", true)`), `vex` (`("worker", false)`), `clara` (`("lead", true)`), and `ops-lead` (`("lead", false)`). Verify `direct_chat_allowed == false` omits `Main chat`, lookup, composer, and `⌥⌘M`/`g o`, lands focus on the list pane with detail on the right (`1440`: `232+1+360+1+846`; `1280`: `232+1+360+1+686`; `1014`: `232+1+360+1+420`; TUI `120×36`: `22+1+54+1+42` dividers at `23` and `78`), never starts work on selection, and fails closed server-side with `forbidden`.
    - *Lead zero execution slots, viewer-scoped `squad_intake`, & Kanban split/promote:* Verify `clara` and `ops-lead` show zero personal `In progress` `[ + ]` slots. Open `ops-lead` with zero chats or prior receipts; verify `list_team_assignments` (keyed by `(profile_id, target_host_id, squad_id)`, no `lead_bot_id` required) returns viewer-scoped `squad_intake_revision: 0`, first drop uses `assign_task_to_slot` (`target_section: "squad_intake"`, `expected_intake_revision: 0` → `1`), stale concurrent visible drop returns `revision_conflict`, an invisible project change leaves another viewer's revision at `0` with no conflict, a hidden-lead folder (`visible_lead_bot_id: null`) drops cleanly by `squad_id`, and personal slot targets on a Lead / `"squad_intake"` on a worker fail closed with `malformed`. **Mode 3a (`clara`, `direct_chat_allowed == true`):** verify `360 pt` rail renders compact `Blocked`/`Waiting`/`In progress`/`Review` groups, `>= 1280 pt` opens 50/50 split (`232+1+603+1+603` at `1440`, `232+1+523+1+523` at `1280`, `280 pt` lanes + `12 pt` gaps, horizontal scroll), and `< 1280 pt` promotes Kanban into the primary canvas on select/expand. **Mode 3b (`ops-lead`, `direct_chat_allowed == false`):** verify master-detail list → detail layout (`1440`: `232+1+360+1+846`; `1280`: `232+1+360+1+686`; `1014`: `232+1+360+1+420`; TUI `120×36`: `22+1+54+1+42` dividers at `23` and `78`).
    - *Internal routing threads, `pending_project` intake, two-phase model selection, receipts & revocation:* Drop ambiguous input (`"maybe revisit this"`) into `clara`'s `Main chat` with no project selected/inferred; verify a WAL-backed `pending_project` receipt (`internal_thread_id: null`, `project_id: null`, `intake_policy_applied: "triage_only"`) loads zero project context. Manually route via message-bubble drag-and-drop or keyboard `m` (`reroute_routing_receipt` with `expected_routing_revision` and `command_id`); verify one hidden WAL-backed `SessionKind::InternalRoutingThread` (excluded from default `list_sessions`) isolated by `(profile_id, project_id)` binds atomically, stale revisions return `revision_conflict`, and duplicate `command_id` replay produces zero duplicate dispatch. Verify two-phase harness/model selection (`Global → Profile → Per-bot (Lead Main chat) → Lead internal-thread default → Per-(profile_id, lead_bot_id, project_id) internal-thread override`, persisted under distinct TOML keys so `clara` = `opus` and `ops-lead` = `haiku` on `acme-core` never collide across reload) round-trips `model` (`opus` → `haiku`, `model: null`, `clear_override: true`, `effective_model`) strictly over `"bot_harness_overrides"` with Synapse §8.1 local-human gate and `env_keys` redaction, leaving the other Lead, `Main chat`, and other projects untouched. Emit `ResyncFrame { reason: "visibility_revoked" }` during an outstanding receipt request; verify immediate hiding, epoch fencing, revalidation, and zero leaked unauthorized project names, IDs, or counts. *(Runtime captures belong to `OOS-40`.)*

### 10.2 Required Future Implementation Evidence

Because this checkout is spec-only (no native client code exists yet), **PR evidence for this spec** covers Markdown/link/anchor/table/width/contrast/diff checks only. Every future Phase 3 implementation PR (starting with `OOS-40` for the Desktop & TUI sidebar) must attach real runtime proof:

- **Soma Desktop (macOS GPUI window):**
  - Captures at **1× and 2×** scale in both **light and dark** modes.
  - Captures at **`1014 pt`**, **`1013 pt`**, **`653 pt`**, and **`652 pt`** widths (plus `200%` text size with VoiceOver).
  - Captures with **Reduce Transparency** and **Reduce Motion** enabled.
  - Measured contrast check on actual composited layers (**≥ 4.5:1** text, **≥ 3.0:1** controls/focus).
  - Keyboard traversal transcript covering `⌘K`, `⌘B`, `⌥⌘B`, `⌘/`, `Tab`/`Shift-Tab`, `c`/`m`/`v`, `Esc`, local node banners/quit prompt, and approval safety assertions.
- **Soma TUI (real PTY running Ratatui):**
  - Captures at **`120×36`**, **`122×36`** (1 lane at 56 usable cols), **`123×36`** (2 lanes at 57 usable cols), **`119×36`** (Standard fallback), **`80×24`**, **`80×23`** (Compact fallback), **`60×16`**, and an undersized frame (e.g., `50×12`).
  - Live resize test confirming no panics, no broken UTF-8/grapheme splits, and preserved IDs/drafts.
  - Captures in **`NO_COLOR=1`** and **ASCII** fallback modes.
  - Keyboard transcript proving the walkthrough assertions above.

For OOS-50, capture the same failed attempt in GPUI and real Ratatui PTYs at the three §6.5 sizes, including both `120×36` Modes 1/3a (`54`-col Main) and Modes 2/3b (`42`-col Detail). Compare the actual buffer cell widths with the fixtures, including wide graphemes and ASCII fallback. Exercise search beyond the preview, a filtered Slowest jump, drawer pagination, focus return, retry and mid-fetch revocation. Confirm the 120-column shell retains dividers at 23 and 78 and no drawer covers the key bar.

### 10.3 Boundary and Interruption Tests

Use a disposable workspace on the local node with one federated peer provenance target containing the same issue key, a staged child, an empty workflow lane, and one transition that starts a run. Record the fixture, client build, display scale or terminal, and event receipts with each capture. Exercise the changed surface on both clients when shared behavior changes.

| Test | Stimulus | Pass condition |
|---|---|---|
| Desktop fit | At default text size resize through `1014`, `1013`, `653`, and `652 pt`, then back. Repeat at 200% text with VoiceOver. | At default size show three, two, two, and one docked panes respectively. Preserve the same issue, draft, and focus. At large text reflow before clipping. VoiceOver reads node, title, state, and actions in order. |
| Terminal fit | Resize `140×20 → 100×40 → 120×36 → 122×36 → 123×36 → 50×12` while editing a draft containing `東京`, a combining accent, and a family emoji. | Compact → Standard → Wide (1 lane → 1 lane → 2 lanes) → Undersized. Return to `80×24` with identical draft bytes, intact glyphs, and zero sends. |
| Scope & cache isolation | Open a matching key from peer provenance while a local reply is unsent. Leave a private Lead Agent draft in project `P`, then open `P` under another account on the same local node and workspace. Revoke access (`VisibilityRevoked`) to a Vault doc and local issue. | No draft or selection crosses targets or accounts (each account sees only its own conversation/reply draft, keyed with origin for peer work). Revoked view immediately purges cached details, outline, and drafts. |
| Node lifecycle & peer loss | Disconnect the federated peer while editing locally; then drop/reconnect the local `soma` socket during active run streaming. | Peer loss leaves all local work usable. Local drop shows reconnect banner with zero duplicate spawn and zero silent mutation replay. |
| Stream pressure | Feed 100 events per second for 60 seconds while scrolling back and invoking search 20 times. Repeat with a test history cap of 500 events to force eviction. | Preserve the reading anchor or show an explicit history boundary. Record peak buffered events and input-to-paint time. At least 19 of 20 search invocations paint within 100 ms on the recorded machine. |
| Decision race | Change scope or expire a request after review opens. Hold `Return` through the change, then disconnect during a fresh decision. | Stale confirmation records zero decisions. A held key never activates `Confirm`. Reconnect shows the authoritative outcome before any retry. |
| Tracker conflict & rate limit | Trigger `Sync now` twice rapidly while typing a reply on `GL-42`, transition `tracker_health` to `rate_limited`, then submit a stale `base_revision` description edit that returns `revision_conflict`. | Coalesces to one `sync_project` call with focus/draft untouched; `rate_limited` banner renders inline with `[RATE LIMITED]` text fallback in `NO_COLOR`; `revision_conflict` preserves 100% of draft bytes in `Upstream vs. Your draft` comparison with zero silent overwrite and zero orphan run dispatch. |

---

## 11. Security Considerations

- **Zero Client-Only State & Pure XDG Storage (`ADR-0003`, `ADR-0009`):** Neither Soma Desktop nor Soma TUI stores authoritative product state, credentials, or policies in opaque proprietary blobs or `~/Library/Application Support/Soma`. All durable state is served over Synapse by `somad`/`engramd` and stored under pure XDG paths (`~/.config/soma`, `~/.local/share/soma`, `~/.local/state/soma`, disposable `~/.cache/soma`).
- **Human-Only Approval Safety:** Approval notifications MUST NOT steal focus, confirmation MUST default to `Back`, and duplicate or held-key activations MUST NOT bypass single-flight reconciliation with `somad`.
- **Revocation & Cache Purge:** Upon `VisibilityRevoked`, both clients MUST purge cached document content, outlines, external tracker issue/comment bodies (including confidential `internal` notes), and drafts referencing the revoked scope immediately and MUST NOT silently replay queued mutations across reconnects.
- **External Tracker Confinement & Link Hygiene (`ADR-0010`):** Clients MUST NEVER store tracker tokens or issue direct HTTP calls to GitHub, GitLab, Redmine, or third-party trackers. External `external_ref.url` actions MUST allow only `https://` (or node-declared admin `http://`) URLs, hard-blocking `javascript:`, `data:`, `file:`, and custom schemes, and comment composers MUST prominently distinguish public upstream comments from confidential internal notes (`private_notes`).
- **Scope & Audience Visibility:** Composers and Vault headers MUST render effective audience and provenance labels so users never accidentally write sensitive content into a broader Circle, public upstream issue tracker, or peer-tainted context.
