# Multica Design Carry-Over Inventory

Illustrated product structure and UI carry-over audit of **Multica** (`multica-ai/multica`) for **Soma**'s native clients: **Soma Desktop** (`apps/desktop`, Rust + GPUI desktop) and **Soma TUI** (`soma` / `apps/tui`, Rust + Ratatui terminal).

Purpose: give Owen and Juno a concrete visual inventory and proposed end structure to review together before **Clara (Design Engineer)** locks final Phase 3 direction alongside [soma-clients.md](soma-clients.md).

> **Sources & Screenshot Gaps**
>
> All screenshots below are official public assets from the open-source [`multica-ai/multica`](https://github.com/multica-ai/multica) repository (`apps/docs/public/images/docs/` and `apps/docs/public/videos/demos/`). No authenticated or credential-gated surfaces were bypassed.
>
> Three surfaces have **no public screenshot** in `multica-ai/multica` as of this audit (Owen can drop in a screenshot later if visual parity is needed before Clara reviews):
> - **Workspace Docs** (sidebar tree, folder nesting, inline doc comment highlights, and block editor)
> - **Command Palette (`⌘K`)** open overlay (grouped results across Pages, Views, Commands, Projects, Issues, Docs, Settings, and *Hand to agent*)
> - **Live Doc Co-editing** presence avatars and conflict banners

---

## Executive Summary Matrix

| Surface | Carry Over As-Is | Adapt for Soma | Defer / Cut |
| --- | --- | --- | --- |
| **App Shell & Navigation** | Workspace switcher, pinned items, `⌘K` quick jump, `C` create issue, `G <key>` chords | Dual-pane rail → unified `232 pt` adaptive sidebar (Soma Desktop) + `22`-col/switcher (Soma TUI); add **Node/Host** indicator & **Approvals** surface; rebind right-inspector toggle to `⌥⌘B` (keeps `⌘/` for Help per `soma-clients.md`) | Electron tray/auto-updater chrome, browser tabs (`+`), floating bottom-bar web overlay |
| **Inbox** | Issue-grouped rows, `Inbox / Snoozed / Archived` tabs, `J/K` nav, `H` snooze, `E` archive, `D` done+archive, `U` unread, `Z` undo | Explicit read toggle (never auto-mark on keyboard focus per `soma-clients.md`); group **Approvals** badges separately without focus theft | `2,000`-row cloud cap, legacy background quick-create recovery notices |
| **Projects & Overview** | Split Chat/Issues+Overview layout, private Lead Agent chat vs. shared Overview/Issues/Activity/Resources, progress formula, check-ins | Resources expand to **Vaults** & **Circles**; **Soma Node** (`soma`) owns orchestration, **Engram** (`engram`) owns Overview/doc refs | Cloud plan-gated private projects (Soma uses Circles & deny-by-default TOML policy) |
| **Issues & Sub-Issues** | Unified create dialog, 4 status categories, project workflows & handoff previews, staged sub-issues, `All/Comments/Activity` fold, threaded replies + resolve/unresolve, Deliverables vN, Wakeups | Project-defined lane order; cross-host handoff preview showing source/dest Node; **no silent status flip** on run completion | LLM auto-title fallback (defer unless configured on local host), custom property limit of `20` |
| **Chat / Sessions** | 1:1 private sessions, project context link, Steer vs. Queue during active runs, persistent wakeups, `$skill` injection, inline `html`/`mermaid` blocks *(no chat slash commands in Multica)* | Persistent per-`(account_id, profile_id, host_id, workspace_id, session_id, thread_id)` drafts; explicit `COMPOSE` mode in Soma TUI (`Return`=newline, `Ctrl-G`=send); no floating window in v1 | External SaaS chat bridges (Slack, Lark, DingTalk, WeChat, Telegram), mobile FAB |
| **Agents, Squads, Skills & Autopilots** | Agent identity vs. runtime separation, Squad leader + `direct` handoff mode, `SKILL.md` bundles + Context Receipt, Autopilot schedule/webhook + Run history + Issue Wakeups tab | Availability comes from **Soma Node** heartbeats; effective scope enforces **On-Behalf-Of (`actor ∩ delegator`)**; Heme deferred as a future harness | Cloud agent marketplace cards (`Coming soon`), Qoder cloud connect, SaaS monthly autopilot quotas |
| **Docs / Knowledge Base** | `Workspace` vs. `Only me` split, folders, manual/local sort, inline selection comments, `Create issue` from checklist/selection, version history & restore | Backed by **Engram** (`engram`) as first-class **Vaults** — adding **always-accessible mounted directories** alongside workspace-scoped docs | Separate optional Collab WebSocket server in v1 (defer live multi-cursor co-editing) |
| **Settings, Runtimes & Environments** | Split `My Account` vs. `Workspace` settings, machine-grouped runtimes, concurrency caps, online/lost/offline grace states, issue sidebar **Environments** (detected + declared services) | Replace single-server **Daemon/Runtimes** with **Soma Nodes** (`soma`), **Circles** (groups), **Vaults**, **federated peer capability grants**, and **Soma Node**-supervised `.soma/environments.toml` services | Billing, Plans, Cloud subscriptions, Cloud PATs, Account suspension/deletion SaaS flows |

---

## 1. App Shell & Navigation

![Multica app shell, left rail, Work sidebar, and Kanban board](assets/multica/01-app-shell-and-board.webp)

### What Multica Does
- **Far-left app rail** (narrow icon strip): Workspace switcher (top), Quick Create Issue (`C`), Search (`⌘K`), primary modes (**Work**, **Team**, **Chat**, **Auto**; plus **Docs** in Web/Desktop), Help (`?`), Settings, and user avatar (bottom).
- **Contextual secondary sidebar**: Changes with the active rail icon (e.g., **Work** shows *Inbox*, *Pinned*, *Views*, and *Projects* with expandable inline issue lists; **Team** shows *Agents*, *Squads & members*, *Skills*, *Runtimes*, *Analytics*).
- **Unified top toolbar** (Desktop): macOS traffic lights, back/forward history (`⌘[` / `⌘]`), tab bar (`+`), view title, filter bar, and right-side utility icons (live working agents pill `+3 6`, quick actions).
- **Global bottom status bar** (wide Desktop/Web): hosts **Ask Multica** floating chat button, active chat chips with running spinners/unread dots, and recent chat history.
- **Command palette (`⌘K`)**: Grouped instant search across Pages, Views, Commands, Members, Workspaces, Projects, Issues (`MUL-123` exact match), Docs (workspace + private), Settings, Cancelled items, and a trailing **Hand to agent** row that opens a prefilled Create Issue draft.
- **Keyboard chords**: `G` then `I` (Inbox), `M` (My Issues), `T` (Issues), `P` (Projects), `C` (Chat), `A` (Agents); `⌘B` left sidebar, `⌘/` right sidebar *(conflicts with `soma-clients.md` §5.2, which reserves `⌘/` for global Help/Keymap — confirmed as `⌥⌘B` below)*, `⇧W` reading width.

### Classification
- **Carry Over As-Is:** Workspace switcher, `⌘K` grouped quick-find/command palette, `C` quick create, `?` keymap overlay, `G <key>` navigation chords, `⌘B` sidebar toggle, live running-agents counter pill.
- **Adapt for Soma:**
  - Collapse Multica's **two-column** left navigation (app rail + secondary sidebar) into a **single unified `232 pt` adaptive sidebar** in Soma Desktop (matching macOS HIG and `soma-clients.md`) with a `22`-col sidebar / `g` switcher in Soma TUI. This keeps 3-pane docked layouts fitting at `1014 pt` instead of pushing horizontal space into double chrome.
  - **Right-inspector shortcut (`⌘/` → `⌥⌘B`):** Multica uses `⌘/` to toggle the right sidebar, whereas `soma-clients.md` §5.2 binds `⌘/` to global **Help / Keymap** in Soma Desktop. Keep `⌘/` for Help and bind `⌥⌘B` for toggling the right inspector.
  - Add **Host / Node connection indicator** (`soma@local` / federated peers) and a first-class **Approvals** destination with non-intrusive pending badge.
  - Keep `⌘K` ranked by exact scoped ID → title prefix → recency, showing host + workspace + type before activation. Opening a search result never dispatches work.
- **Defer / Cut:** Multi-tab browser bar inside the desktop window, bottom-bar floating chat overlay (`Ask Multica`), Electron tray/updater chrome.

---

## 2. Inbox & Triage

![Multica Inbox sidebar with grouped rows and inline issue triage bar](assets/multica/02-inbox-triage.jpg)

### What Multica Does
- **Three tabs:** `Inbox`, `Snoozed`, `Archived` (active tab shows label; inactive tabs collapse to icons with tooltips).
- **One row per issue**, newest first, merging multiple notifications into a single row with status icon, title, timestamp, and unread dot. Optional second line when *Compact rows* is off.
- **Inline triage bar** pinned on the open inbox item: **Status**, **Assignee**, **Quick actions**, **⋯** (`U` mark unread/read, `D` mark done & archive, `⇧E` unsubscribe & archive), **Snooze** (`H`, supports natural language like `fri 3pm` or `2 days`), and **Archive** (`E`).
- **Auto-leave rules:** Configurable *Archive issues you handle* (`Never`, `When you complete it`, `When you complete it or trigger an agent`, `Custom`). Run-failed notifications auto-archive for everyone once the issue moves to `in_review` or terminal (`blocked` keeps them visible).
- **Undo:** `Z` reverts archive, snooze, done+archive, or unsubscribe within 10 seconds without starting an agent run.
- **Key updates only:** On issues assigned to others, default subscriptions surface only `@`-mentions, thread replies, and human-attention status transitions (`in_review`, `blocked`, `done`).
- **Agent scoping:** Agents can manage the upstream human's inbox only when verified by delegation chain; agents themselves have no inbox (`@agent` starts a run directly).

### Classification
- **Carry Over As-Is:** Issue-grouped rows, `Inbox / Snoozed / Archived` split, natural-language snooze, `J`/`K` navigation, `H`/`E`/`D`/`U`/`⇧E`/`Z` triage loop, *Key updates only* noise filter, run-failed auto-archive behavior (except `blocked`), and explicit bulk actions (*Mark all as read*, *Archive all read*, *Archive completed*).
- **Adapt for Soma:**
  - **Explicit read state only:** Moving keyboard focus across an Inbox row in Soma Desktop or Soma TUI must **never** auto-mark it read (`soma-clients.md` §6.2). Acknowledge only through the last displayed event; a later update keeps the group unread.
  - **Defer reordering while navigating:** New updates queue behind a `Show updates` cue rather than jumping rows under the user's cursor.
  - **Approvals separation:** Show pending approvals as an explicit badge/queue accessible from Inbox and Sidebar without stealing focus mid-triage.
- **Defer / Cut:** Hard `2,000`-notification cloud auto-archive cap, legacy background quick-create recovery notifications.

---

## 3. Projects & Project Overview

![Multica Project split view with private Lead Agent chat and shared Issues pane](assets/multica/03-project-chat-and-issues.jpg)

![Multica Project full-page Board view with right-side Overview and Resources panel](assets/multica/04-project-board-and-overview.webp)

### What Multica Does
- **Two distinct lead concepts:**
  - **Project lead** (shared): Member or agent shown in Overview/All Projects; can switch project workflow.
  - **Your Lead Agent** (personal): Each member picks their own private planning/coordination agent for the project's left-pane chat.
- **Split Project page (default):**
  - Left pane: **Private Lead Agent chat** with *Check-in* clock (`30m` / `1h` / `4h` / `Daily` with quiet hours; auto-pauses after 5 days idle), running-issues strip (`1 issue running`), and *Organize context*.
  - Right pane: Shared **Issues** list and **Overview** (description injected into every run, status, priority, dates, progress bar, resources, and newest-first **Activity** feed).
- **View switcher:** Toggle between **Chat** and full-page **Issue board / list / table / swimlanes / Gantt**.
- **Progress formula:** `done / (total − closed)` rounded down (100% strictly means every in-scope issue is done). When `total − closed == 0` (a new project, or one with only `cancelled` issues), Multica **omits progress** rather than dividing by zero (`0 / 0`). Project status stays independent from issue statuses.
- **Resources:** GitHub repos (clone + optional ref) and local directories on specific machines (direct or isolated git worktree).
- **All Projects view:** Table or Board grouped by status, priority, lead, or folder.

### Classification
- **Carry Over As-Is:** Clear separation between private Lead Agent chat and shared Overview/Issues/Activity/Resources, exact progress formula (omitting progress when in-scope count `total − closed == 0` to avoid `0 / 0`), independent project vs. issue status, scheduled *Check-in* clock (off by default), and `Chat ↔ Board/List` top switcher.
- **Adapt for Soma:**
  - Project **Resources** expand beyond GitHub repos and raw local dirs to include **Engram Vaults** (always-accessible mounted dirs + workspace-scoped doc sets) and **Circle access policies**.
  - **Soma TUI** defaults directly to the Project picker + Issues List/Board (with Lead Agent chat one key away in `Chat`), since two-pane chat+board needs `≥ 120` columns.
  - Replace Multica's `Entire workspace | Project members only` binary visibility with Soma **Circles** + deny-by-default TOML topology.
- **Defer / Cut:** Business/Scale plan gating on private projects; Gantt view in v1 (keep List, Board, Table first).

---

## 4. Issues, Sub-Issues, Workflows, Runs & Wakeups

![Multica Issue detail with active agent badge, Wakeups, PRs, Environments, and Execution log](assets/multica/05-issue-detail-working.webp)

![Multica Workflow status picker showing handoff target and Quick Actions](assets/multica/06-issue-workflow-handoff.jpg)

![Multica inline New Wakeup popover attached to an issue](assets/multica/07-issue-wakeup-popover.jpg)

![Multica Execution Log modal with timing breakdown and structured steps](assets/multica/08-execution-log-modal.webp)

### What Multica Does
- **Unified Create Issue dialog (`C`):** Quick brain-dump or full structured form in one modal — assignee quick-switch bar (`⌥1`–`⌥3`), optional title (auto-derived if blank), `/` block editor, `#` issue links, parent/sub-issue picker, *Create another* preserving project/status/assignee.
- **Status categories:** Four lifecycle categories — `unstarted` (`backlog`, `todo`), `started` (`in_progress`, `in_review`, `blocked`), `done` (`done`), `closed` (`cancelled`). Custom statuses inherit one category and an *Auto-start agents* toggle.
- **Project Workflows:** Ordered status columns where entering a step can hand off to a specific agent, squad, member, or **Project lead**, with optional step instructions, *When done →*, and *If rejected →* routes. Moving an issue shows who takes over and offers to stop the previous agent's active run.
- **Staged Sub-Issues:** Parent breadcrumb + **View issue tree** modal + numbered **stages** (`1, 2, 3...`). Later stages wait for all earlier stages to close (`done`/`cancelled`). System wakeup notifies the parent's assignee *after all delivered* or *after all closed*.
- **Unified Activity Timeline & Thread Resolution:** Replies nest under their top-level thread, with a right-edge thread outline tick bar for jumping straight to a discussion (even when folded). Consecutive quiet runs and activity entries fold into expandable summary rows; `All / Comments / Activity` filter toggles focus. Failed, cancelled, active, and output-bearing runs stay unfolded. Threads support **Resolve / Unresolve** (via UI and `issue comment resolve|unresolve`), folding resolved discussions while keeping them searchable and jumpable.
- **Deliverables:** Files uploaded in comments (not description inputs) are grouped in the right sidebar with automatic versioning (`v2`) when re-uploaded with the same name and MIME type. Inline Markdown/PDF preview shares the right sidebar (toggled via `⌘/` in Multica; see the `⌘/` conflict note in §1).
- **Live Execution Log:** Timing bar comparing **Model** vs. **Tools** time, step count, search & filter, tool call rows, **Context receipt** (showing which skills were written to disk before launch), and `Restrict tool details` privacy toggle.
- **Quick Actions:** Reusable one-click prompts in the sidebar (or `/` in composer) scoped to *Just me* or *Team*.
- **Issue Wakeups:** Rule attached to an issue (`At a time`, `Check regularly`, `Someone replies`, `Field changes`, `Run ends`, `Sub-issues finish`, `PR CI/merge/conflict`, `Another issue's status`, plus custom events) with *Trigger once* / *Repeat* caps, deadline timeout, and silent check-ins. Bound to workflow step so stale runs get `409 workflow_step_moved`.
- **Views:** List, Board, Table, Gantt, Swimlane; filterable and saveable as private (`Only me`) or shared (`Workspace members`) **Saved Views** with dynamic calendar date filters (`Today`, `Last 3 days`, `Last 7 days`).

### Classification
- **Carry Over As-Is:** Four lifecycle categories, project-defined workflows with handoff previews, staged sub-issues, unified timeline with folded quiet rows and `All/Comments/Activity` filter, **threaded replies with Resolve/Unresolve folding** (and thread outline ticks), versioned Deliverables, Wakeup rules + step binding (`409 workflow_step_moved`), Quick Actions, and Saved Views with dynamic date filters.
- **Adapt for Soma:**
  - **List ↔ Board parity (`v`):** Both views always obey **project-defined workflow order**, preserve active filters and selected issue ID, and render **run-start warnings** before committing any move/assignment that dispatches an agent.
  - **Run vs. issue independence:** A run finishing (`succeeded` / `failed`) updates only the run badge unless **Soma Node** (`soma`) emits an authoritative issue status transition (`soma-clients.md` §8.1).
  - **Tail-follow & reconnect safety:** Live run logs render at `0 ms` (no per-line animation), freeze scroll when scrolled up with a `N new events` counter + `f` jump-to-tail, deduplicate replayed sequence numbers, and show explicit gap markers (`— N events unavailable —`).
  - **Cross-host handoffs:** Preview both source and destination **Soma Node** when dispatching across federated hosts.
  - **Default unassigned:** Issue creation defaults to unassigned unless the project workflow explicitly declares a step handler.
- **Defer / Cut:** Server-side LLM auto-title generation (defer unless explicitly configured on local host), Gantt & Swimlane views in v1 (ship List + Board + Table first), hard `20` custom property limit, GitLab/external CI webhook assumptions outside standard VCS integration.

---

## 5. Chat & Sessions

![Multica direct 1:1 agent chat with session list and structured Markdown table reply](assets/multica/09-chat-session.jpg)

### What Multica Does
- **Private 1:1 sessions** off the issue board, optionally linked to a **Project context** (`+ → Project context` or `⌘K → Link to project...`).
- **Conversation starters** (up to 3) fill the composer without auto-sending; **suggested follow-ups** below replies send on click (`Shift+click` inserts into composer).
- **Skill invocation & slash commands:** Typing `$` in chat or comments attaches a workspace skill for that single turn. **Slash commands do not exist in Multica Chat** (`apps/docs/content/docs/chat.mdx` documents only `$skill`, `+ → Project context`, and `⌘K → Link to project...`; `/` quick-action insertion and `/note` exist only in issue comments).
- **Steer vs. Queue during active runs:** Keep typing while the agent works — **Steer** injects guidance into the active run at a safe boundary; **Queue** holds ordered messages (with *Move up/down*, *Send now*, *Edit*, *Remove*, *Clear all*) for the next turn.
- **Structured live blocks:** Inline rendered `html` and `mermaid` previews with placeholder while streaming and `Show all / Show less` toggles.
- **Progress folding:** Latest 6 tool steps expand live and auto-fold once the final answer begins.
- **Chat Wakeups:** Same condition/time wakeup strip above the composer as issues (up to 10 active wakeups/conversation, 30-day reminder horizon).
- **Session organization:** Rename (inline double-click), Pin, Archive (read-only), Delete.
- **Floating Quick Chat (`⌘J` / `⇧⌘J`):** Persistent bottom-bar overlay with `Add this page as context` (`Tab`).

### Classification
- **Carry Over As-Is:** 1:1 private session model, optional project context link, `$skill` one-shot attachment, Steer vs. Queue controls, inline `html`/`mermaid` blocks, auto-folding tool steps, conversation starters, and chat wakeups strip.
- **Adapt for Soma:**
  - **Strict draft keying:** Key unsent drafts by `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)` so switching Profiles, hosts, or sessions never drops or leaks draft text (`soma-clients.md` §6.6).
  - **Unknown-outcome write handling:** Distinguish *sending*, *delivered*, *failed* (safe to retry), and *unknown receipt* (lost ack — reconcile before resending).
  - **Soma TUI terminal ergonomics:** Dedicated `COMPOSE` mode (`Return` inserts newline, `Ctrl-G` sends, `Esc` exits compose before leaving session).
  - **No floating window in v1:** Chat lives as a first-class primary destination in Sidebar (`Chat`) and inside Project split view (Soma Desktop wide).
- **Defer / Cut:** Chat slash commands (none exist in Multica today; keep `$skill` and `⌘K` / `:` instead of inventing a separate chat `/` grammar in v1), floating desktop chat overlay (`⌘J`), mobile round FAB, external chat SaaS bridges (Slack, Lark, DingTalk, WeChat, Telegram).

---

## 6. Agents, Squads, Skills & Autopilots

![Multica Team sidebar and Agent detail view with Properties and Instructions](assets/multica/10-agent-detail.webp)

![Multica Squad detail view with Leader badge, role descriptions, and delivery workflow](assets/multica/11-squad-detail.webp)

![Multica Skills library list](assets/multica/12-skills-list.webp)

![Multica Autopilot editor showing Runbook, cron schedule trigger, and next run preview](assets/multica/13-autopilot-detail.webp)

### What Multica Does
- **Agents:** Reusable configuration (name, avatar, display-only description, instructions, starters, skills, runtime + model + thinking level, access `Only me / Entire workspace / Specific people`, concurrency, env, MCP). Two independent status badges: **Availability** (online / offline / unstable from runtime) and **Workload** (working / queued / idle from runs).
- **Squads:** One **leader agent** + member agents/humans with role descriptions and squad instructions. Two collaboration modes:
  - **Leader assigns** (default): every member reply returns to the leader.
  - **Members hand off directly**: members `@`-mention the next member directly, bouncing back to the leader on 3 ping-pong rounds, 20 handoffs/24h, failure, or missing target.
  - Portable **`.squad` ZIP export/import** (`SQUAD.md` + `agents/*.md` + `skills/`), stripping secrets and runtime bindings.
- **Skills:** Reusable `SKILL.md` + supporting files (`references/`, `templates/`, `scripts/`, up to 8 MiB). Created manually, from local folder/archive, from URL (GitHub/ClawHub/Skills.sh with in-place *Update from source*), or copied from a runtime. **Context receipt** verifies delivery before launch.
- **Autopilots:** Recurring work triggered by **cron schedule** (with timezone + next-run preview) or **webhook** (with event/payload condition filters and `Idempotency-Key` dedup). Two modes: *Create issue* or *Run only*. A **Run history** section on each autopilot (visible in screenshot 13 and `multica autopilot runs`) lists trigger source, timestamp, status, linked issue/run, and failure/skip reason; webhook deliveries also store replayable delivery records. A second tab (**Issue wakeups**) lists every active wakeup in the workspace.

### Classification
- **Carry Over As-Is:** Agent config vs. runtime vs. run separation, dual Availability + Workload badges, Squad leader + `direct` handoff mode with loop guards, `.squad` portable export/import, `SKILL.md` package format + Context receipt, Autopilot Runbook + schedule/webhook triggers + **Run history** (with trigger source, linked issue/run, skip/failure reason, and delivery replay) + *Issue wakeups* tab.
- **Adapt for Soma:**
  - **Effective-scope enforcement:** Every agent run and delegation chain enforces On-Behalf-Of (`actor ∩ delegator`) inside **Soma Node** (`soma`) and **Engram** (`engram`).
  - **Host & capability visibility:** Roster rows display the hosting **Soma Node** and declared capabilities; unreachable nodes mark availability `Unknown (offline)` (`soma-clients.md` §6.7).
  - **External harnesses first:** Bind agents to uniform Rust harness adapters (Antigravity, Codex, Claude Code, OpenCode, Mistral Vibe); **Heme** remains a deferred future harness behind the same contract.
  - **Access model:** Replace `Only me / Entire workspace / Specific people` with **Circles** + deny-by-default TOML grants.
- **Defer / Cut:** Cloud plan-gated `Specific people` access, SaaS monthly autopilot run quotas, Skills *Analytics* charts in v1.

---

## 7. Docs / Knowledge Base (→ Soma Vaults)

> **Screenshot gap:** `multica-ai/multica` has no public Workspace Docs screenshot in `apps/docs/public/`. Documented directly from `apps/docs/content/docs/workspace-docs.mdx`.

### What Multica Does
- **Two visibility roots:** `Workspace` (shared with every member) and `Only me` (private to creator + agents they run).
- **Hierarchy & sorting:** Nested folders with manual drag-and-drop (*Team order*) or local sorts (*Name A–Z*, *Recently updated*, *Created date*), collapse state persisted per workspace.
- **Rich Markdown block editor** (up to 256 KiB): `/` commands (headings, checklists, callouts, toggles, code blocks, Mermaid, HTML preview, tables, images/files), `#` issue links, `@` doc chips (private docs render as `"Private doc"` to unauthorized viewers), right-hand heading outline (≥ 3 headings).
- **Anchored discussions:** Select up to 4,000 chars → inline **Comment** thread (`Open / Resolved`, marked *Text changed* if passage edited). `@`-mentioning an agent starts a run that replies and edits the doc.
- **Issue creation from docs:** Hover any checklist item or select text → **Create issue** inserts an issue chip and adds a backlink to the doc.
- **Version history:** Grouped per author (~30 min window), links to originating doc comment if edited by an agent, one-click preview & restore (creates a new version).

### Classification
- **Carry Over As-Is:** `Workspace` vs. `Only me` baseline split, folder tree with manual/local sort, right-hand heading outline, anchored quote comments (`Open / Resolved`), checklist/selection → *Create issue* with backlinks, version history & non-destructive restore.
- **Adapt for Soma (Major Architectural Upgrade via Engram):**
  - Back all docs with **Engram** (`engram`) over Synapse (`engram-client`), so Docs, Memory, Recall, and Priming share one durable Markdown engine.
  - Introduce **Vaults** as the top-level container with **two first-class kinds**:
    1. **Mounted Directories** — always-accessible local/shared filesystem folders mounted into **Engram** (`engram`) (live Markdown files, specs, personal notes) scoped by **Circles** and `actor ∩ delegator`.
    2. **Workspace Docs** — Multica-style workspace-specific folders and documents managed inside a project/workspace.
  - Graceful degradation: when **Engram** (`engram`) is unreachable or a doc is denied, show an inline `engram unavailable` / `Access denied` badge without breaking **Soma Node** (`soma`) issues or chat (`soma-clients.md` §7).
- **Defer / Cut:** Separate optional real-time Collab WebSocket server (multi-cursor live co-editing) in v1 — ship optimistic revision checks (`--base-revision`) + draft preservation on conflict first.

---

## 8. Settings, Runtimes & Connected Environments

![Multica Runtimes list showing local machine vs. cloud services](assets/multica/14-runtimes-list.webp)

![Multica Settings sidebar split into My Account and Workspace details](assets/multica/15-workspace-settings.webp)

### What Multica Does
- **Two-section Settings sidebar:**
  - *My Account:* Profile, Preferences, Shortcuts, Issue, Chat, Notifications, API Tokens, Daemon, Updates.
  - *Workspace:* General (name, description, context, slug, issue prefix, danger zone), Repositories, GitHub, Integrations, Labs, Members, Labels, Properties (plus Workflows, Quick Actions, Billing on full nav).
- **Runtimes list:** Separates local **Machines** (your computer + detected CLIs + online/recently lost/offline status + concurrency caps + remote restart/update) from **Cloud services** — in screenshot 14, **Qoder Cloud Agents** shows **Connect / Not connected** (live connection action), while **Cursor Cloud Agents** and **Claude Managed Agents** show **Coming soon** placeholders.
- **Connected Issue Environments** (visible in screenshot 05, documented in `environments.mdx` and `multica env`): Issue-sidebar panel listing live services started by an issue's runs, grouped by machine:
  - *Detected:* daemon auto-discovers TCP ports/apps inside a run's working directory (open, copy URL, stop; stopped when run ends).
  - *Declared:* repositories declare `[environments.<name>]` in `.multica/environments.toml`; daemon supervises the process with URL, live logs, TTL/expiry, and start/stop/restart controls across turns.
- **Heartbeat & grace rules:** 15s WebSocket heartbeat; 0–5 min `Recently lost`, then `Offline`; 3-hour reconnect grace before queued/active runs fail with `runtime_offline`.
- **Quota bar:** Bottom-nav **Runtime quota** popover showing remaining % across plan windows (5h / weekly / monthly) for supported CLIs.
- **Local MCP merging:** Daemon merges managed agent MCP servers with user-level config files on the machine without uploading local credentials.

### Classification
- **Carry Over As-Is:** `My Account` vs. `Workspace` settings split, shortcut remapping UI, notification leaving-inbox rules, machine-grouped runtime health table, concurrency caps, `Recently lost` vs. `Offline` grace indicators, local-only MCP merging (never uploading local secrets), and the **issue-sidebar Environments** pattern (URL, logs, TTL/expiry, start/stop/restart for declared services).
- **Adapt for Soma:**
  - Replace single-server **Daemon / Runtimes** with **Soma Nodes** (`soma up` / `soma serve`): each node hosts `soma` orchestration + embedded or remote **Engram** (`engram`), declares harness adapters, and shows live transport (`Unix socket` / `authenticated TCP+TLS`).
  - Rename `.multica/environments.toml` to `.soma/environments.toml` supervised by **Soma Node** (`soma`) on the owning host (deferring automatic TCP port-scanning until after declared services ship).
  - Add first-class settings pages for **Circles** (who belongs to which groups), **Vaults** (mounted directories + workspace doc roots + TOML policy preview), and **Federation / Peer Grants** (scoped cross-node capabilities, deny-by-default).
  - Show **On-Behalf-Of (`actor ∩ delegator`)** audit view for Vault/memory access.
- **Defer / Cut:** Cloud **Billing / Subscriptions / Plans**, Cloud runtime integrations (**Qoder Cloud Agents** live connect, plus **Cursor Cloud Agents** and **Claude Managed Agents** `Coming soon` placeholders), Cloud account deletion/suspension flows, SaaS Labs toggles.

---

## Proposed End Structure for Soma

### Information Architecture & Navigation Tree

Both **Soma Desktop** (GPUI, `232 pt` adaptive sidebar) and **Soma TUI** (`soma`, Ratatui, `22`-col wide sidebar or `g` switcher) share one canonical hierarchy (reconciled with [profiles-spaces.md](../architecture/profiles-spaces.md) / `ADR-0012`):

```text
[Profile / Node Switcher]    Work ▾  (soma-local · ● Online | Peers: 1)
[Workspace Switcher]         ws: oos ▾  (2 local · ⇧⌘W / g w)
[Space Switcher]             [AC] Acme Core ▾  (1/2)
[Quick Jump  ⌘K / :]         [New Issue  c]
──────────────────────────────────────────────────────────
Team & Bots (Space)          ▾ [S] Soma Core (3)  → lead pinned first (clara)
                               ○ dr-eggbot        → standalone (acme-nas)
──────────────────────────────────────────────────────────
Inbox            (unread)     → Tabs: Inbox · Snoozed · Archived
Approvals        (pending)    → Neutral-focus review sheet / queue
Chat             (unread)     → 1:1 sessions · Project context · Wakeups
Docs / Vaults                 → Always-accessible Mounts · Workspace Docs · Only me
──────────────────────────────────────────────────────────
Views                         → My Issues · Working · All Issues · Saved Views
Pinned Projects               → # soma  ·  # engram  ·  …
All Projects                  → List · Board · Table (+ Project Chat/Overview)
──────────────────────────────────────────────────────────
Agents & Squads               → Agents · Squads · Skills
Autopilot                     → Schedules & Webhooks · Issue Wakeups
──────────────────────────────────────────────────────────
Settings                      → Account (Profile, Shortcuts, Notifications)
                              → Workspace (General, Workflows, Labels, Quick Actions)
                              → Infrastructure (Soma Nodes, Circles, Vaults, Peer Grants)
```

### Key Screen Map

| Destination | Soma Desktop (`≥ 1014 pt`, 3-pane) | Soma Desktop (`653–1013 pt`, 2-pane) | Soma TUI (`120×36`, 3-pane) | Soma TUI (`80×24` / `60×16`) |
| --- | --- | --- | --- | --- |
| **Inbox** | Sidebar · Grouped list · Issue + triage bar | Sidebar · In-place Issue w/ back | Sidebar · Grouped list · Inspector | 1-pane stack (`g` / `Esc`) |
| **Approvals** | Sidebar · Queue · Review sheet (`10 pt` radius) | Sidebar · Review view (neutral focus) | Full-page review view (neutral focus per `soma-clients.md` §6.8) | Full-page review view |
| **Projects** | Sidebar · Chat/Issues split OR Board/List · Overview | Sidebar · In-place switcher (`Chat \| Issues`) | Sidebar · List/Board (`W≥57` → 2 lanes) · Inspector | Picker → List/Board → Detail |
| **Issue Detail** | Docked Inspector (`360 pt`) or full view | In-place detail w/ `< Back` | Right Inspector (`42 col`) + full-pane Log | Stacked sections + Log view |
| **Chat** | Sidebar · Session list · Transcript (+ thread pane) | Sidebar · Transcript w/ back | Sidebar · Session list · Transcript + `COMPOSE` | Picker → Transcript + `COMPOSE` |
| **Docs / Vaults** | Sidebar (Mounts + Workspace) · Markdown · Outline/Comments | Sidebar · Markdown w/ toggleable drawer | Sidebar · Tree · Rendered Markdown | Tree → Markdown viewer |
| **Agents & Squads** | Sidebar · Roster/Skills · Detail & capability inspector | Sidebar · Detail w/ back | Sidebar · Roster · Target inspector | Searchable list → Detail |
| **Autopilot** | Sidebar · Rules/Wakeups tabs · Runbook/Trigger editor & Run history | Sidebar · Rule detail & Run history w/ back | Sidebar · Rules list · Trigger inspector & Run history | List → Rule detail / Run history |
| **Settings** | Sidebar (Account / Workspace / Infra) · Form canvas | Same (collapses sidebar `< 653 pt`) | Section picker · Read/edit key-value | Section list → View |

### Confirmed Structure Decisions (Ready for Clara)

1. **Docs / Vaults placement:** Top-level right below `Chat` (Always-accessible Mounts · Workspace Docs · Only me).
2. **Project default view:** Chat-first split view (with Board/List + Overview toggleable alongside).
3. **Unified macOS sidebar:** Single native `232 pt` macOS sidebar (collapsing Multica's dual-rail nav; preserves `1014 pt` 3-pane breakpoint).
4. **Right-inspector shortcut:** Keep `⌘/` for Help/Keymap and bind `⌥⌘B` for toggling the right inspector.
5. **Screenshot gaps:** Proceeding without authenticated Workspace Docs / `⌘K` / co-editing screenshots.
