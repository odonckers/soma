# Soma Desktop & Soma TUI Design and Interaction Specification

Canonical Phase 3 design and interaction contract for **Soma Desktop** (`soma-desktop`, Rust + GPUI desktop client / macOS `Soma.app`) and **Soma TUI** (`soma-tui`, Rust + Ratatui terminal client) in **soma**.

Both clients speak **Synapse** (`synapse`) to **somad** (`somad`, live orchestration, runs, issues, approvals, sessions) and **engram** (`engram` / `engramd`, durable Markdown memory, recall, priming, and workspace documents).

> [!IMPORTANT]
> **Legacy Highlands/dither styling is retired in both clients.** Neither Soma Desktop nor Soma TUI ships Highlands textures, dithered gradients, decorative scanlines, or retro borders. Visual hierarchy comes from surface contrast, typography, hairline dividers, spacing, and crisp focus indicators.

---

## Table of Contents

1. [Scope and Non-Goals](#1-scope-and-non-goals)
2. [Design References and Decisions](#2-design-references-and-decisions)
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
7. [Synapse Data Boundary and Capability Flags](#7-synapse-data-boundary-and-capability-flags)
8. [Live Streaming, Reconnect, and Approval Safety](#8-live-streaming-reconnect-and-approval-safety)
9. [Worked Layouts (`OOS-4`)](#9-worked-layouts-oos-4)
10. [Phase 3 Walkthrough and Verification Matrix](#10-phase-3-walkthrough-and-verification-matrix)

---

## 1. Scope and Non-Goals

**In scope:**
- Concrete visual tokens, layout breakpoints, focus/selection rules, motion rules, and terminal fallbacks for Soma Desktop and Soma TUI.
- Stable, citable contracts for all eight core Multica-parity surfaces.
- Shared keyboard action table, event-streaming semantics, reconnect reconciliation, and approval safety invariants.
- Worked layouts for the same issue (`OOS-4`) across desktop and terminal viewports.
- A repeatable Phase 3 verification walkthrough and platform evidence requirements.

**Non-goals:**
- No Rust/GPUI/Ratatui client scaffolding or UI code in this document.
- No Synapse wire-protocol changes; missing capabilities are flagged explicitly in Section 7.
- No Highlands/dither compatibility theme.

---

## 2. Design References and Decisions

| Reference | Principle Adopted | Concrete Soma Decision |
|---|---|---|
| [Apple macOS HIG — Sidebars](https://developer.apple.com/design/human-interface-guidelines/sidebars) | Adaptive navigation hierarchy with native window chrome | Keep macOS traffic lights, window drag/resize/full-screen, and a unified `48 pt` toolbar. Restrict vibrancy to the navigation sidebar with opaque fallback when Reduce Transparency is enabled or the platform lacks vibrancy. |
| [Arc — Spaces and pins](https://resources.arc.net/hc/en-us/articles/44412972248471-Arc-Sunset-Key-Dates-and-What-to-Expect) | Workspace-local favorites separated from ephemeral lists | Pin projects per `(host, workspace)` at the top of the Sidebar. Keep pinned items visually distinct from live Inbox and active session lists. |
| [Things — Quick Find](https://culturedcode.com/things/support/articles/2803584/) | Direct keyboard jumps from anywhere | `⌘K` (Soma Desktop) and `:` (Soma TUI) open a unified command and jump palette covering hosts, workspaces, projects, issues by ID/title, sessions, squads, and actions. |
| [Zed — Key Bindings and Contexts](https://zed.dev/docs/key-bindings) | Focus-scoped actions and predictable precedence | Single-key browse shortcuts (`c`, `m`, `v`) fire only in browse contexts. Precedence is strictly: **Modal > Editor > Pane > Workspace**. |
| [Linear — Board Layout](https://linear.app/docs/board-layout) | Consistent selection and workflow order across List and Board | Both views read the same project-defined workflow order and share the same active filter set and selected object ID when toggling views (`v`). |
| [Multica — Issues](https://multica.ai/docs/issues) | Clear parent/staged-child relationships and assignment semantics | Render parent breadcrumb and ordered child stages (`stage N`). Warn before an assignment or status transition starts an agent run. |
| [Multica — Inbox](https://multica.ai/docs/inbox) | Grouped notifications instead of flat event noise | Group inbox notifications by issue ID with change previews and explicit mark read/unread actions. Never auto-clear unread state merely by moving keyboard focus across a row. |

---

## 3. Soma Desktop Design Tokens (GPUI, Logical Points)

### 3.1 Window Chrome and Surfaces

Keep the platform control inset clear. Only empty toolbar space drags the window. Collapse secondary commands into More before shortening the breadcrumb. Compose a GPUI window root with separate focus handles and action contexts for navigation, collection, detail and overlay. Keep selection and scroll anchors outside virtualized rows. Update the affected view by scoped ID without rebuilding the window on each stream event.

- **Native window controls:** Keep macOS traffic lights inset in the leading end of the unified `48 pt` toolbar. Support standard titlebar dragging, window edge resizing, the system titlebar double-click preference, and native full screen.
- **Unified toolbar height:** `48 pt` across the main window. Contains sidebar toggle, current workspace/project breadcrumb, view switcher, search trigger (`⌘K`), and host connection indicator.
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

Use 16 pt pane gutters, 8 pt between a 16 pt icon and text, 48 pt two-line rows and 12 pt card padding. Keep a 1 pt split reservation even when painting a single physical pixel at 2×. Use a 4 pt downward offset, 12 pt blur and 16% black shadow on floating surfaces. At 200% text size grow rows and re-evaluate pane fit before clipping controls.

| Token | Value | Usage |
|---|---|---|
| Spacing grid | `4 / 8 / 12 / 16 / 24 / 32 pt` | All padding, gaps, and margins snap to this scale |
| Default row height | `32 pt` | Sidebar items, list rows, inbox rows, roster rows (grows with dynamic text) |
| Minimum hit area | `28 × 28 pt` | All interactive buttons, icon triggers, checkboxes, close/dismiss controls |
| Control radius | `6 pt` | Buttons, inputs, badges, chips, row selection highlights |
| Sheet / popover radius | `10 pt` | Command palette, menus, approval sheets, confirmation dialogs |
| Divider width | `1 pt` | Hairline separators between Sidebar, Collection, and Inspector panes |

### 3.4 Color Tokens (sRGB, Light / Dark Parity)

Verify the opaque pairs below using sRGB relative luminance. Test actual composited vibrancy layers at **≥ 4.5:1** for normal text and **≥ 3.0:1** for UI controls and focus rings.

| Token | Light | Dark | Notes |
|---|---|---|---|
| `canvas` | `#FFFFFF` | `#191B20` | Primary content area (list, board, issue detail, chat transcript) |
| `panel` | `#F5F6F8` | `#24272E` | Sidebar opaque fallback, toolbars, grouped headers, inspector chrome |
| `elevated` | `#FFFFFF` | `#2C303A` | Floating sheets, popovers, command palette |
| `hover` | `#EBEEF2` | `#2F333C` | Pointer hover surface on transparent/canvas items |
| `pressed` | `#E0E4EA` | `#383D48` | Active press state |
| `selection` | `#E0ECFF` | `#253E61` | Active selected row/card fill (distinct from focus ring) |
| `selection_inactive` | `#E8EBEF` | `#313640` | Selected row/card when its pane or window does not hold focus |
| `text` | `#191B20` | `#F5F6F8` | Primary readable text |
| `secondary` | `#525B68` | `#BAC2CD` | Metadata, timestamps, secondary labels |
| `disabled` | `#525B68` | `#BAC2CD` | Unavailable action with lock, readable reason and no hover response |
| `border` | `#D1D6DE` | `#3A404B` | Hairline dividers and passive containers |
| `border_strong` | `#6E7785` | `#8A93A2` | Input outlines, checkboxes, active control borders |
| `accent` | `#0056BC` | `#84BEFF` | Primary links, active indicators, checked controls |
| `accent_hover` | `#00469A` | `#A1CEFF` | Primary button hover fill |
| `accent_pressed` | `#00387C` | `#66AEFF` | Primary button pressed fill |
| `accent_text` | `#FFFFFF` | `#111827` | Label color on `accent` / `accent_hover` / `accent_pressed` |
| `focus_ring` | `#0056BC` | `#84BEFF` | `2 pt` keyboard focus ring, drawn with `2 pt` clearance outside control bounds |
| `success` / `success_bg` | `#116B3C` / `#E6F4EC` | `#63D095` / `#183326` | Completed runs, healthy host, approved state |
| `warning` / `warning_bg` | `#8A4F00` / `#FDF1DC` | `#F2B857` / `#3B2B14` | Run-start warnings, paused/stale state, expiring approvals |
| `danger` / `danger_bg` | `#B3261E` / `#FBEAEA` | `#FF8980` / `#3F1E1E` | Denied/failed states, destructive confirmations, expired approvals |
| `info` / `info_bg` | `#0056BC` / `#E0ECFF` | `#84BEFF` / `#253E61` | Running indicators, reconnect notices, informational badges |

**Minimum opaque contrast** across each listed set, rounded to two decimals. Compare unrounded values to the threshold. Decorative dividers carry no essential state.

| Foreground | Backgrounds | Light | Dark | Minimum |
|---|---|---|---|---|
| text | canvas, panel, elevated, hover, pressed, selection, selection_inactive | 13.50 | 10.01 | 4.5:1 |
| secondary, disabled | Same seven surfaces | 5.39 | 6.02 | 4.5:1 |
| accent | Same seven surfaces | 5.38 | 5.56 | 4.5:1 |
| accent_text | accent, accent_hover, accent_pressed | 6.87 | 7.66 | 4.5:1 |
| focus_ring, border_strong | Same seven surfaces | 3.55 | 3.49 | 3:1 |
| success | success_bg | 5.80 | 7.13 | 4.5:1 |
| warning | warning_bg | 5.87 | 7.63 | 4.5:1 |
| danger | danger_bg | 5.62 | 6.46 | 4.5:1 |
| info | info_bg | 5.76 | 5.56 | 4.5:1 |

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

Default widths in logical points with `1 pt` hairline dividers:
- **Navigation (Sidebar):** `232 pt` default (collapsible via toolbar toggle).
- **Collection (Inbox / Projects / Board / List / Roster):** `420 pt` minimum.
- **Inspector / Detail (Issue Detail, Thread, Run Log):** `360 pt` default when docked.

Combined fit thresholds:
- **3-pane docked (`≥ 1014 pt`):** `232 + 1 + 420 + 1 + 360 = 1014 pt`. Sidebar, Collection, and Inspector all remain visible. Extra width goes to Collection (up to comfortable line length) and Inspector.
- **2-pane in-place detail (`653 – 1013 pt`):** `232 + 1 + 420 = 653 pt`. Sidebar and Collection are visible; opening an item replaces the Collection view in place with a back control returning focus/scroll to the exact row.
- **1-pane drawer (`< 653 pt`):** Below Sidebar + Collection fit, collapse Sidebar into an overlay drawer toggled from the toolbar; primary content occupies full width and detail opens in place.

### 3.8 State Restoration

Persist and restore **focus target**, **scroll offset**, and **selected IDs** keyed by `(host_id, workspace_id, object_id)`. Switching workspaces or reconnecting restores each workspace's exact anchor rather than resetting to row 0.

---

## 4. Soma TUI Layout and Terminal Rules (Ratatui, Cells)

All Soma TUI dimensions are in terminal **columns × rows** (character cells).

### 4.1 Breakpoints

At undersized dimensions preserve drafts and disable decisions until the full review is accessible. Clip hints before identifiers and render nothing into zero-sized regions. Restore the cursor, alternate screen and input mode on exit or error.

Evaluate viewport checks **in order** against both minimum width **and** minimum height so every `(cols, rows)` pair has an unambiguous layout (including mixed dimensions such as `119×36` and `80×23`):

1. **Wide (3-pane)** — `cols >= 120` **and** `rows >= 36`: `22` col Sidebar + `1` divider + `54` col Collection + `1` divider + `42` col Inspector (`22 + 1 + 54 + 1 + 42 = 120`). Give columns beyond 120 to Collection. Bottom row reserved for contextual key bar.
2. **Standard (1-pane stack)** — `cols >= 80` **and** `rows >= 24`: single primary pane (`full width`) with explicit navigation switcher (`g` / `:`) and stacked detail push/pop navigation. Covers e.g. `119×36` and `80×24`. Header keeps host + workspace + view identifiable.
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
- In no-color mode, convey state via **text labels and markers** (`[RUNNING]`, `[BLOCKED]`, `[UNREAD]`, `[EXPIRED]`, `>`, `*`), never color alone.
- In ASCII mode, replace box-drawing characters (`│`, `─`, `┌`, `┐`, `└`, `┘`), bullets (`●`, `·`), and ellipses (`…`) with `|`, `-`, `+`, `*`, `.`, and `...`.

---

## 5. Shared Keyboard, Focus, and Accessibility Rules

### 5.1 Context Precedence

Input events resolve from innermost to outermost layer:

**Modal / Sheet** > **Text Editor / Compose** > **Focused Pane** > **Workspace / Global**

A lower layer never intercepts a key handled by a higher layer.

### 5.2 Shared Action Table

Rank authorized jumps by exact scoped ID, title prefix, then recency. Show host, workspace and type before activation. Opening a search result never dispatches work. On dismissal restore the invoking control by ID. If removed, focus the next visible sibling, previous sibling or pane heading in that order and announce the change.

| Action | Soma Desktop (GPUI) | Soma TUI (Ratatui) | Scope | Notes |
|---|---|---|---|---|
| Command / Quick Find | `⌘K` | `:` | Global | Jumps to hosts, workspaces, projects, issues, sessions, actions |
| Navigation | Sidebar toggle | `g` | Browse | Focus navigation, then `a` opens Approvals in Soma TUI |
| Compose | `e` | `e` | Thread or session | Restore the draft for this exact target |
| Resume follow | `f` | `f` | Log viewer | Jump to latest and clear the new-event count |
| Quit | `⌘Q` | `q` | Workspace | Protect pending drafts, suppress bare q in editors |
| Navigate items | `↑` / `↓` (`←` / `→` for lanes) | `↑` / `↓` or `j` / `k` (`←`/`→`/`h`/`l` lanes) | Browse | Moves focus cursor without stealing drafts |
| Open / Activate | `Return` | `Return` | Browse | Opens selected row, expands group, or activates focused button |
| Traverse focus regions | `Tab` / `Shift-Tab` | `Tab` / `Shift-Tab` | Pane / Modal | Moves between sidebar, collection, inspector, and controls |
| Dismiss one layer | `Esc` | `Esc` | Layered | Closes modal → exits compose → pops detail → clears active filter |
| Create item | `c` | `c` | Browse-only | Suppressed inside any text editor, input, or IME composition |
| Move issue / status | `m` | `m` | Browse-only | Opens workflow Move picker with run-start warning when applicable |
| Switch List ↔ Board | `v` | `v` | Browse-only | Preserves active filters and selected issue ID |
| Insert newline | `Return` | `Return` | Compose | Always inserts a newline in multi-line editors |
| Send / Submit compose | `⌘Return` | `Ctrl-G` | Compose | Submits reply/comment; preserves draft text on error/offline |
| Help / Keymap | `⌘/` | `?` | Global | Displays visible, context-filtered key help overlay |

### 5.3 Composition, IME, and Paste Protection

- During active IME pre-edit composition, **never** trigger single-key shortcuts (`c`, `m`, `v`, `j`, `k`, `q`, `Esc` dismissal of parent dialog) or submit forms on `Return`.
- Bracketed paste (Soma TUI) and clipboard paste (Soma Desktop) insert raw text into the editor without executing embedded newlines as `Send` or embedded characters as browse shortcuts.
- On network failure, timeout, or denied write, preserve the full draft text locally and surface an inline error distinguishing a **rejected write** (safe to edit and resend) from an **unknown outcome** (timeout / lost acknowledgement; reconcile before resending if the server lacks idempotent writes).

### 5.4 Accessibility Requirements

- **Soma Desktop:** Every interactive control exposes an accessible name, role, state (selected, expanded, checked, disabled, busy), and logical reading order matching visual layout (Toolbar → Sidebar → Collection → Inspector → Modal). Every pointer action (drag-and-drop, hover preview, click badge) has a full keyboard equivalent.
- **Soma TUI:** Always render a compact contextual key bar on the bottom row showing the active mode's primary bindings (`? help`), plus explicit mode badges (`BROWSE`, `COMPOSE`, `FILTER`, `REVIEW`).

---

## 6. Surface Contracts

Every surface below obeys these **shared state rules** unless overridden inline:
- **Loading:** Non-blocking inline placeholder/skeleton matching final row geometry (no layout shift); focus stays in the pane.
- **Empty:** Single concise explanation of why the list is empty plus the primary recovery action (e.g., `Clear filters` or `Create issue`).
- **Denied (auth/ACL):** Explicit `Access denied` state naming the host/resource and missing permission. Never infer permission from whether a button happens to be rendered; server/Synapse errors remain authoritative.
- **Offline / Disconnected:** Inline host status banner showing last synced timestamp, read-only cached view where available, and explicit `Retry` / reconnect action. Pending mutations are **not** silently dropped or replayed without user visibility.
- **Retry:** Retries reads in place without disturbing focus, scroll, or unsent drafts. For writes, distinguish a **rejected write** (not applied; safe to retry) from an **unknown outcome** (timeout, disconnect, or lost acknowledgement). Attach and reuse a stable client operation ID (idempotency key) where `somad` supports it; otherwise reconcile the target state before allowing a resend, or clearly display that delivery is **unknown** rather than risking a duplicate write.

### 6.1 Sidebar

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | `232 pt` adaptive sidebar with vibrancy (opaque fallback), workspace switcher, pinned projects, Inbox unread count, Chat/Sessions, Squads/Agents | `22`-col wide pane or switcher view with host + workspace header always visible |
| Entry | Always docked (`≥ 653 pt`) or opened via toolbar drawer button (`< 653 pt`) | `Tab` to sidebar (wide) or `g` / `:` navigation switcher (narrow) |
| Primary action | Select workspace, pinned project, or top-level surface (`Inbox`, `Projects`, `Chat`, `Squads`, `Approvals`) | Same via `↑`/`↓` (`j`/`k`) + `Return` |
| Exit / Focus return | Selecting a destination moves focus to Collection; closing drawer returns focus to the triggering toolbar button | Same; `Esc` from narrow switcher returns to previous pane & row |
| Loading / Empty / Denied / Offline | Shared rules; cached workspace list stays visible with offline badge if host drops; pinned list empty shows `Pin a project` hint | Shared rules with `[OFFLINE]`, `[UNREAD: N]`, and plain-text pin labels |

### 6.2 Inbox

Acknowledge only through the last displayed event. A later update keeps the group unread. While navigating, defer reordering behind Show updates. Unsubscribe changes future delivery independently of read state.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Notifications grouped by issue ID with change preview summary, latest timestamp, unread dot, and explicit Mark Read / Mark Unread actions | Grouped issue rows (`OOS-4 (3 updates)`); expand inline to inspect individual changes |
| Entry | Sidebar → `Inbox` or `⌘K` jump | Navigation → `Inbox` or `:inbox` |
| Primary action | `Return` opens the grouped issue detail preserving the Inbox anchor; explicit button/shortcut toggles read/unread | `Return` expands/opens grouped issue; `r` toggles read/unread explicitly |
| Exit / Focus return | `Esc` or Back returns to the **exact same grouped issue row** and scroll offset | Same anchor restoration |
| Loading / Empty / Denied / Offline | Shared rules; empty state shows `All caught up`; never auto-mark read on cursor focus | Shared rules; plain `[UNREAD]` marker and count |

### 6.3 Projects

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Project header (name, host, description link), saved filter chips, project-defined workflow summary, List/Board view switch | Project picker list with active filter summary line and explicit `Clear filters` action |
| Entry | Sidebar pinned project or `⌘K` | Navigation picker or `:project <name>` |
| Primary action | Select project, toggle saved filter, or switch view (`v`) | Same via picker, filter toggle, and `v` |
| Exit / Focus return | Restores last selected issue/filter per `(host, workspace, project)` | Same |
| Loading / Empty / Denied / Offline | Shared rules; empty filtered state offers `Clear filters` as primary button | Shared rules with `[NO MATCHES] Clear filters (x)` |

### 6.4 Board and List

Show ID, title, status, assignee, priority and due date in that order. Move trailing fields into detail as space contracts. In Soma Desktop use 280 pt minimum lanes with 12 pt gaps.

In Soma TUI measure the usable Collection width `W` after allocating other panes, dividers and any reserved gutters. Each lane needs at least 28 cells including its markers and padding. Separate adjacent lanes by one cell. Below 57 cells show only the selected lane with neighbor counts. At 57 cells two lanes fit (`28 + 1 + 28`). Show up to `floor((W + 1) / 29)` lanes in workflow order, keeping the selected lane visible. Shorten or omit neighbor names to keep counts visible.

In both clients, Left and Right retain the nearest row or focus an empty lane heading. A dropped card and Move use the same review showing destination, assignee and side effects. On revision conflict show the server state and require a new choice. Offer Reveal if a confirmed move takes the issue out of the current filter.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | List: virtualized rows (`32 pt` min height). Board: workflow-ordered lanes matching project config. Drag-and-drop AND equivalent `m` Move picker | List: table rows with ID, title, status, assignee. Board: adjacent lanes when `W ≥ 57`. Below 57 cells show one lane with neighbor counts, for example `← (2) \| [in_progress (1)] \| (0) →` |
| Entry | Project view or `v` toggle between List and Board | Same |
| Primary action | `Return` opens Issue detail; drag or `m` moves selected issue to a target workflow status | `Return` opens Issue detail; `m` opens Move picker |
| Workflow & safety | Always render lanes in **project-defined workflow order** (never hard-coded alphabetical). Warn inline before a move/assignment triggers an agent run | Same order and explicit confirmation warning before a run-starting move |
| Exit / Focus return | Toggling `v` preserves active filters and selected issue ID; cancelling `m` returns focus to the same row/card | Same |
| Loading / Empty / Denied / Offline | Shared rules; empty lane displays valid drop/move target message | Shared rules |

### 6.5 Issue and Runs

Create opens a sheet or full editor with project, optional parent and stage, title, description, status and assignee. Require a title unless the server offers derivation. Show priority, labels and dates under properties. Default to unassigned unless an explicit project default is shown. Distinguish Save from Create and start. Preview assignment and any dispatching mentions, including destination host. A cross-host handoff shows both source and destination and links the resulting issue on receipt.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Editable title/description/status/assignee, parent breadcrumb, ordered staged children (`stage N`), threaded activity comments, and collapsible live run log (`mono 12/18 pt`) | Stacked detail sections (header/metadata, description, parent & children, threads) with drill-down into threads and full-pane live log with explicit `[FOLLOW]` / `[PAUSED +N]` indicator |
| Entry | `Return` from Inbox, List, Board, or `⌘K` | `Return` from Inbox, List, Board, or `:OOS-4` |
| Primary action | Edit metadata (with run-start warning on assignment/status), reply in thread (`⌘Return`), expand/inspect run log | Drill into section/thread, compose reply (`Ctrl-G`), open full-pane run log |
| Exit / Focus return | `Esc` exits editor first, then collapses inspector / pops detail back to source row with scroll intact | `Esc` exits compose → exits log/thread → pops back to source row |
| Loading / Empty / Denied / Offline | Shared rules; missing `engram` doc links render an unavailable badge without failing `somad` metadata | Shared rules |

### 6.6 Chat and Sessions

Key drafts by account, host, workspace, session and thread. Keep the recipient and reply parent above the composer. Distinguish sending, delivered, failed and unknown receipt. Offer retry only after confirming failure. Never copy text into another target or expose revoked content.

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Session list, live transcript, thread side pane, and multi-line compose box with **persistent draft per target session/thread** | Session picker, scrollable transcript, and explicit `COMPOSE` mode (`Return` = newline, `Ctrl-G` = send) |
| Entry | Sidebar → `Chat` or `⌘K` | Navigation → `Chat` or `:chat` |
| Primary action | Switch session, read/reply in thread, send message | Pick session, enter `COMPOSE`, send with `Ctrl-G` |
| Exit / Focus return | Switching targets saves current draft immediately and restores target's draft; `Esc` exits compose before leaving session | Same |
| Loading / Empty / Denied / Offline | Shared rules; rejected send preserves draft for resend, while a lost acknowledgement reuses the operation ID or reconciles before resending (showing unknown delivery if non-idempotent) | Shared rules |

### 6.7 Squads and Agents

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Roster rows showing name, squad, availability state, host, declared capabilities, and assignment preview before dispatching work | Searchable roster list; inspect full target details (host, availability, capabilities) before confirming dispatch |
| Entry | Sidebar → `Squads` or assignee picker | Navigation → `Squads` or `:squads` |
| Primary action | Inspect agent/squad details; preview assignment impact (warns if assignment will start a run) | Search, inspect target, confirm assignment/dispatch |
| Exit / Focus return | `Esc` returns to previous view or issue assignee field | Same |
| Loading / Empty / Denied / Offline | Shared rules; unreachable host marks agent availability `Unknown (offline)` | Shared rules with `[OFFLINE]` |

### 6.8 Approvals

| Property | Soma Desktop (GPUI) | Soma TUI (Ratatui) |
|---|---|---|
| Layout | Review sheet (floating `10 pt` radius) displaying requester, host, requested action, scope, consequences, expiry countdown, and explicit Approve / Deny / Defer controls | Full-page review view displaying the exact same fields and explicit decision controls |
| Entry | User clicks pending approval indicator, opens from Inbox/Sidebar, or jumps via `⌘K` — **never auto-steals focus mid-typing** | User opens from queue/navigation (`:approvals`) — **never steals focus mid-typing** |
| Initial focus | Always lands on a **neutral control** (e.g., `Defer / Close` or summary header), never on `Approve` or `Deny` | Same neutral initial focus |
| Primary action | Deliberate decision confirmation (disables duplicate submission immediately while in flight) | Same |
| Exit / Focus return | **Before submission**, `Esc` defers without deciding and returns focus to the prior pane, draft, or editor untouched. **After submission** (request in flight), `Esc` only closes the sheet while preserving the pending locked state across dismissal and reopening until reconciled with `somad` | Same |
| Loading / Empty / Denied / Offline | Reconcile stale, expired, or disconnected decisions from `somad` before allowing another action. Expired approvals show read-only `[EXPIRED]` state with no active Approve button | Same |

---

## 7. Synapse Data Boundary and Capability Flags

Clients never reach directly into daemon storage or infer permissions locally.

| Data / Concern | Authoritative Source | Missing-Capability / Degraded Handling |
|---|---|---|
| Workspaces, hosts, ACL rejections | `somad` over `synapse` | Display explicit host status and server denial reason; never hide/infer permissions from UI state alone |
| Projects, workflows, saved filters, issues, parent/staged children, comments | `somad` over `synapse` | If workflow metadata is unavailable, render read-only status text rather than inventing lane order |
| Live agent runs, event streams, sequence cursors | `somad` over `synapse` | Flag if server lacks resumable cursor replay; show reconnect gap notice instead of silently claiming completeness |
| Approvals, expiry timestamps, idempotent decision state | `somad` over `synapse` | If decision idempotency or server-side expiry check is missing, block blind retry until reconciled |
| Squads, agents, host availability, capabilities | `somad` over `synapse` | Display `Unknown` availability when heartbeat/capability data is absent |
| Durable Markdown memory, recall, priming, workspace docs | `engram` over `synapse` | Flag `engram unavailable` inline on doc references; keep `somad` issue/chat surfaces usable |

---

## 8. Live Streaming, Reconnect, and Approval Safety

### 8.1 Log Streaming and Reconnect

- **Tail-follow rule:** Auto-scroll follows new events **only when anchored at the tail**. Scrolling up by even one line freezes the viewport anchor and displays a `N new events` counter with an explicit `Jump to tail / Resume` control (also resumes when the user manually scrolls back to the bottom).
- **Bounded history & batched redraws:** Cap in-memory retained log lines per run (e.g., evict oldest lines into a "load earlier" boundary) and coalesce incoming bursts into frame-aligned redraw batches so rapid output never starves input handling.
- **No per-event animation:** Individual log lines render immediately (`0 ms`).
- **Gap and duplicate reconciliation:** Track monotonically ordered event IDs / sequence numbers per run. On reconnect:
  1. Deduplicate replay by run and cursor, including events evicted from the visible buffer. Keep a detached reading viewport stable across eviction. Render output as inert text, including terminal control sequences.
  2. Detect missing sequence ranges and render an explicit inline gap indicator (`— N events unavailable —`) until backfilled.
- **Run vs. issue independence:** A run reaching `succeeded` or `failed` updates the run status badge only. It does **not** automatically alter issue status unless `somad` emits an authoritative issue-status update.

### 8.2 Approval Safety Invariants

1. **Zero focus theft:** An approval arriving while the user is typing in Compose, searching, or moving an issue triggers a non-intrusive badge/indicator only.
2. **Neutral landing:** Opening the review sheet/page focuses a neutral control, never `Approve`.
3. **Deliberate confirmation:** Choosing Approve or Deny opens a summary with Back focused. Require separate navigation to Confirm and a fresh activation. Ignore repeat keys and double-click carryover. Revalidate host, acting identity, scope, revision and expiry on submission.
4. **Single-flight submission:** Disable both `Approve` and `Deny` immediately upon submit until `somad` responds.
5. **Reconcile before retry:** On timeout, disconnect, `409 Conflict`, or expiry, refresh the authoritative approval record from `somad` before re-enabling any action.
6. **Safe dismissal:** **Before submission**, `Esc` defers without recording a decision. **After submission**, `Esc` only hides the review UI while keeping the request's pending locked state across dismissal and reopening until reconciled with the authoritative `somad` result (approved, denied, expired, or still pending).

---

## 9. Worked Layouts (`OOS-4`)

The same issue (`OOS-4: Deep dive: Apple-grade native design & interaction spec for Soma Desktop (GPUI) and Soma TUI (Ratatui)`) is shown across all five target viewports below.

### 9.1 Soma Desktop — `1440 × 900 pt` (3-pane docked)

```text
+------------------------------------------------------------------------------------------------------+
| [o o o]  soma / oos   |  OOS-4                                    [List | Board]  [Cmd+K]  [Online]  |  48 pt toolbar
+-------------------+---+-------------------------------------------+---+------------------------------+
| Navigation        |   | Collection (List, workflow order)         |   | Inspector (OOS-4)            |
| 232 pt            |   | 846 pt                                    |   | 360 pt                       |
|-------------------|   |-------------------------------------------|   |------------------------------|
| Workspace: soma   |   | > [in_progress]  (1)                      |   | OOS-4  [in_progress]         |
|  * Inbox      (2) |   |   OOS-4  Apple-grade native spec    Kit   |   | Assignee: Kit (Soma Core)    |
|  * Chat       (1) |   |     [selected + focus ring]               |   | Parent: none                 |
|  * Squads         |   |                                           |   | Children: 0 staged           |
|  * Approvals  (1) |   | v [adversarial_review] (0)                |   |------------------------------|
|                   |   |   (drop or press m to move)               |   | Description                  |
| Pinned Projects   |   |                                           |   | Canonical Phase 3 design     |
|  # soma           |   | v [in_review] (0)                         |   | contract for Soma clients.   |
|                   |   |                                           |   |------------------------------|
|                   |   |                                           |   | Run Log [FOLLOW] (collapse)  |
|                   |   |                                           |   | 15:34 checkout odonckers/soma|
|                   |   |                                           |   | 15:35 contrast checks PASS   |
+-------------------+---+-------------------------------------------+---+------------------------------+
Math: 232 (sidebar) + 1 (divider) + 846 (collection) + 1 (divider) + 360 (inspector) = 1440 pt wide.
      48 (toolbar) + 852 (content) = 900 pt tall.
```

### 9.2 Soma Desktop — `800 × 600 pt` (2-pane in-place detail)

Because `800 < 1014 pt` (`232 + 1 + 420 + 1 + 360`), the docked Inspector collapses and `OOS-4` opens **in place** inside the `567 pt` primary pane with a Back control returning focus/scroll to the list row.

```text
+----------------------------------------------------------------------+
| [o o o]  soma   |  < Back to List   OOS-4       [Cmd+K]   [Online]   |  48 pt toolbar
+-----------------+---+------------------------------------------------+
| Navigation      |   | In-Place Detail (567 pt)                       |
| 232 pt          |   |------------------------------------------------|
|-----------------|   | OOS-4  Apple-grade native design spec          |
| Workspace: soma |   | Status: in_progress   Assignee: Kit            |
|  * Inbox    (2) |   |------------------------------------------------|
|  * Chat     (1) |   | Canonical Phase 3 contract at                  |
|  * Squads       |   | docs/design/soma-clients.md                    |
|  * Approvals(1) |   |------------------------------------------------|
|                 |   | Activity Thread (2)  |  Run Log [FOLLOW]       |
| Pinned          |   | 15:34 Clara: PASS for triage                   |
|  # soma         |   | 15:35 Kit: Verifying tokens & layouts          |
+-----------------+---+------------------------------------------------+
Math: 232 (sidebar) + 1 (divider) + 567 (in-place detail) = 800 pt wide.
      48 (toolbar) + 552 (content) = 600 pt tall.
```

*(Below `653 pt` wide, the `232 pt` sidebar collapses into an overlay drawer.)*

### 9.3 Soma TUI — `120 × 36` cells (3-pane wide)

Header, divider, and key bar lines are exact **120** display columns (`header` and `divider` split into exact `[22, 54, 42]`, `22 + 1 + 54 + 1 + 42 = 120`). Body rows split into **`[22, 54, ≤42]`** (trailing blank inspector cells are omitted to avoid trailing whitespace). Focus (`>`) sits at col 0 and selection (`*`) at col 1 inside the collection pane (`>*OOS-4`).

```text
soma@local / oos      | Projects > soma  [List]  v:board  m:move             | OOS-4  [in_progress]  Kit        [BROWSE]
----------------------+------------------------------------------------------+------------------------------------------
  Inbox           (2) | in_progress (1)                                      | Title: Apple-grade native spec
  Projects        (*) |>*OOS-4  Apple-grade native spec               Kit    | Host:  local   Workspace: oos
  Chat            (1) |                                                      | Parent: none   Children: 0
  Squads              | adversarial_review (0)                               |
  Approvals       (1) |   (empty lane)                                       | Thread (2)
                      |                                                      | Clara: PASS for triage.
Pinned                | in_review (0)                                        | Kit:   Drafting design contract.
  # soma              |   (empty lane)                                       |
                      |                                                      | Run Log [FOLLOW]
                      |                                                      | 15:34 checkout ok
                      |                                                      | 15:35 contrast PASS
:cmd  Tab:pane  ↑↓:nav  Enter:open  c:new  m:move  v:view  ?:help  q:quit                              [BROWSE | Online]
```

*(Middle panes expand vertically to fill all 36 rows; row 1 is the header and row 36 is the contextual key bar.)*

### 9.4 Soma TUI — `80 × 24` cells (1-pane stack)

Divider and bar lines are exact **80** display columns. Focus (`>`) sits at col 0 and selection (`*`) at col 1 (`>*Thread (2)`).

```text
soma@local / oos | < List | OOS-4 [in_progress] | Kit                   [BROWSE]
--------------------------------------------------------------------------------
Title:    Apple-grade native design & interaction spec
ID:       OOS-4     Parent: none     Children: 0     Host: local
Status: in_progress (todo > in_progress > adversarial_review > in_review > done)

Summary:
  Canonical Phase 3 contract for Soma Desktop (GPUI) and Soma TUI (Ratatui).

Sections:
>*Thread (2)           - Latest: Clara (PASS for triage)
  Run Log [FOLLOW]     - 15:35 contrast checks PASS
  Approvals (1)        - Pending review (press g a to open)
--------------------------------------------------------------------------------
:cmd  Esc:back  Enter:open  m:move  g:nav  ?:help               [80x24 | Online]
```

### 9.5 Soma TUI — `60 × 16` cells (compact)

Divider and bar lines are exact **60** display columns. Focus (`>`) sits at col 0 and selection (`*`) at col 1 (`>*Thread (2)`).

```text
local/oos  OOS-4 [in_progress]  Kit       [COMPACT | Online]
------------------------------------------------------------
Apple-grade native design & interaction spec
for Soma Desktop (GPUI) and Soma TUI (Ratatui).

>*Thread (2)        Latest: Clara triage PASS
  Run Log [FOLLOW]  15:35 contrast PASS
  Move status (m)   next: adversarial_review
------------------------------------------------------------
:cmd Esc:back Enter:open m:move ?:help               [60x16]
```

---

## 10. Phase 3 Walkthrough and Verification Matrix

### 10.1 Repeatable Walkthrough (Run on Both Soma Desktop and Soma TUI)

1. **Grouped notification:** Open `Inbox`, confirm multiple updates for one issue are grouped into one row with an unread marker. Toggle read/unread explicitly, open the issue, then press `Esc`/Back.
   - *Assert:* Focus and scroll return to the exact same grouped Inbox row; no unrelated row was marked read.
2. **List → Board switch:** Open project `soma`, apply a filter, select a staged child issue, and press `v`.
   - *Assert:* Lanes follow project-defined workflow order; active filter and selected child ID remain selected across the switch.
   - **Soma TUI at `120×36`** — Switch List → Board with the inspector open. Verify the same selected child and active filter, one lane with neighbor counts in the 54-cell Collection, and both dividers fixed at columns 23 and 78 (one-based). The sidebar and inspector remain 22 and 42 cells wide. With two or more workflow statuses and no reserved gutters, resize to `122×36` then `123×36`. Expect one lane at 56 cells and two at 57.
3. **Move selected child:** Press `m` (or drag in Soma Desktop) on the selected child toward a status that triggers a run.
   - *Assert:* A run-start warning appears before committing; cancelling with `Esc` causes zero unintended dispatches.
4. **Live run log & scroll-back:** Start or inspect a live run log at the tail (`[FOLLOW]`). Scroll up by ≥ 3 lines while new events arrive.
   - *Assert:* Viewport anchor stays frozen; new-event counter increments; individual log lines do not animate; explicit resume returns to tail and clears the counter.
5. **Reconnect with duplicate events:** Drop and restore the daemon stream while replaying 2 already-seen event IDs and omitting 1 sequence number.
   - *Assert:* Duplicate events are deduplicated (zero duplicate rows); the missing range displays an inline gap indicator; run completion does not silently change issue status.
6. **Draft preservation & lost-ack send:** Open `Chat`, type a multi-line reply (`Return` inserts newline), fail the send or switch to another session and switch back. Then simulate a send whose server write succeeds while its acknowledgement is lost.
   - *Assert:* Draft text is preserved intact across target switches and rejected writes; `⌘Return` (Soma Desktop) or `Ctrl-G` (Soma TUI) is required to send; the lost-acknowledgement scenario yields **exactly one** delivered message (via operation-ID retry or reconciliation/unknown-delivery notice).
7. **Squad inspection:** Open `Squads`, search and inspect an agent/squad's host, availability, and capabilities without dispatching.
   - *Assert:* Preview clearly identifies the target and causes zero unintended dispatches.
8. **Approval flow (expired, valid, and delayed acknowledgement):** While typing in Chat, have an approval arrive. Open it explicitly: first inspect an expired approval, then open a valid approval, dismiss once with `Esc` before submitting, reopen, and submit once (double-clicking/double-pressing rapidly). Also test pressing `Esc` **after** submission while `somad`'s acknowledgement is delayed.
   - *Assert:* Arrival never steals focus from Chat; initial focus lands on a neutral control; expired approval cannot be approved; pre-submit `Esc` defers without deciding; post-submit `Esc` keeps the pending locked state across dismissal/reopening until reconciled; rapid double submission results in **exactly one** accepted decision reconciled from `somad`.

### 10.2 Required Future Implementation Evidence

Because this checkout is spec-only (no native client code exists yet), every Phase 3 implementation PR must attach real runtime proof:

- **Soma Desktop (macOS GPUI window):**
  - Captures at **1× and 2×** scale in both **light and dark** modes.
  - Captures with **Reduce Transparency** and **Reduce Motion** enabled.
  - Measured contrast check on actual composited layers (**≥ 4.5:1** text, **≥ 3.0:1** controls/focus).
  - Keyboard traversal transcript covering `⌘K`, `Tab`/`Shift-Tab`, `c`/`m`/`v`, `Esc`, and approval safety assertions.
- **Soma TUI (real PTY running Ratatui):**
  - Captures at **`120×36`**, **`119×36`** (Standard fallback), **`80×24`**, **`80×23`** (Compact fallback), **`60×16`**, and an undersized frame (e.g., `50×12`).
  - Live resize test confirming no panics, no broken UTF-8/grapheme splits, and preserved IDs.
  - Captures in **`NO_COLOR=1`** and **ASCII** fallback modes.
  - Keyboard transcript proving the walkthrough assertions above.

### 10.3 Boundary and interruption tests

Use a disposable workspace with two authorized hosts containing the same issue key, a staged child, an empty workflow lane and one transition that starts a run. Record the fixture, client build, display scale or terminal, and event receipts with each capture. Exercise the changed surface on both clients when shared behavior changes.

| Test | Stimulus | Pass condition |
|---|---|---|
| Desktop fit | At default text size resize through 1014, 1013, 653 and 652 pt, then back. Repeat at 200% text with VoiceOver. | At default size show three, two, two and one docked panes respectively. Preserve the same issue and focus. At large text reflow before clipping. VoiceOver reads host, title, state and actions in order. |
| Terminal fit | Resize 140×20 → 100×40 → 120×36 → 50×12 while editing a draft containing `東京`, a combining accent and a family emoji. | Compact → Standard → Wide → Undersized. Return to 80×24 with identical draft bytes, intact glyphs and zero sends. |
| Scope isolation | Open the matching key on the second host while the first has an unsent reply. Revoke access to the first. | No draft or selection crosses hosts. A revoked view exposes no cached details. |
| Stream pressure | Feed 100 events per second for 60 seconds while scrolling back and invoking search 20 times. Repeat with a test history cap of 500 events to force eviction. | Preserve the reading anchor or show an explicit history boundary. Record peak buffered events and input-to-paint time. At least 19 of 20 search invocations paint within 100 ms on the recorded machine. |
| Decision race | Change scope or expire a request after review opens. Hold Return through the change, then disconnect during a fresh decision. | Stale confirmation records zero decisions. A held key never activates Confirm. Reconnect shows the authoritative outcome before any retry. |

The stream fixture models a sustained burst and deliberately crosses the test cap twelve times in volume. The 100 ms budget matches one control feedback interval. Measure first visible feedback independently of network completion.
