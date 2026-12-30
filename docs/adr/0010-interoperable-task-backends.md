---
id: ADR-0010
title: Interoperable Common Tracker Protocol and Staged Adapter Architecture
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - docs/protocol/synapse.md
  - docs/architecture/authorization.md
  - docs/design/soma-clients.md
  - .ael/system.k
  - scripts/check_boundaries.py
---

# ADR-0010: Interoperable Common Tracker Protocol and Staged Adapter Architecture

## Status

Accepted (2026-12-30).

## Context

Personal and family Soma stacks need a zero-setup built-in task system out of the box ([ADR-0009](0009-glass-box-xdg-and-zero-friction-ux.md)), whereas engineering teams and organizations frequently standardize on external issue trackers—specifically **GitHub Issues**, **GitLab Issues**, **Redmine**, or third-party and internal trackers (Linear, Jira, Shortcut, bespoke systems)—and want Soma's boards, workflows, and autonomous coding squads to operate directly against those trackers without migrating away or duplicating work.

Any interoperable task design must satisfy five existing architectural constraints simultaneously:

1. **Synapse Uniformity ([ADR-0003](0003-synapse-open-wire-protocol.md)):** Soma Desktop, Soma TUI, Native iOS, and bots communicate exclusively over Synapse (`ServiceKind::Somad`). Clients must never embed GitHub, GitLab, or Redmine HTTP SDKs, hold tracker credentials, or diverge by backend.
2. **Sparse Cursor Replay & Sub-Millisecond Offline Reads:** Synapse subscriptions require monotonic `Sequence(u64)` replay (`previous -> sequence` in [synapse.md](../protocol/synapse.md) §6.1) and `< 1 ms` offline-capable board, list, and inbox reads ([soma-clients.md](../design/soma-clients.md) §6). Remote REST/GraphQL APIs (`80–600 ms` latency, rate-limited, no Soma `Sequence` log) cannot be uncached pass-throughs.
3. **Single-WAL Orchestration Causality:** Unlike Engram's loosely coupled Documents and `150 ms` degradable early-turn priming ([ADR-0005](0005-engram-dual-scope-documents-and-vaults.md)), `somad` atomically joins `IssueId` transitions with `WorkflowDefinition`, `TaskRunRecord`, `RunLogBuffer`, `ApprovalRecord` (`HeldRun`), worktree allocation, `IssueWakeup`s, ordered sub-issue `stage` barriers, `PeerHandoffRecord`s, `issue_hops`, and per-principal `InboxItem`s in single-WAL `StoredEvent::Batch` commits.
4. **Monotonic On-Behalf-Of (OBO) Security & Zero-Friction XDG ([ADR-0006](0006-circles-vaults-obo-federated-authorization.md), [ADR-0009](0009-glass-box-xdg-and-zero-friction-ux.md)):** External tracker credentials must never live inline in Git-managed `somad.toml`, leak into child coding-harness environments, allow low-privilege callers or federated peers ([ADR-0007](0007-apple-first-local-node-and-tailscale-networking.md)) to launder a shared bot's tracker write permissions, or allow public-repository issue comments to auto-dispatch bots or poison Engram shared minds.
5. **Universal Extensibility Without Penalizing First-Party Trackers:** Four structural options were evaluated:
   - *Option 1 (Dedicated `soma-tasks` Synapse daemon, Engram pattern):* Rejected because splitting task state into a third daemon shatters single-WAL causality between status transitions and `somad`'s runs/approvals/inbox across two `LogId`s and halts all boards and workflows whenever `soma-tasks` is unavailable.
   - *Option 2 (Compiled in-process Rust `TaskBackend` adapters only):* Preserves single-WAL atomicity, `< 1 ms` local projection, and in-memory secret confinement, but closes the ecosystem—supporting Linear, Jira, Shortcut, or internal trackers would require monorepo Rust code and recompiling `soma`.
   - *Option 3 (Out-of-process stdio provider binaries for every external tracker):* Unlocks any-language extensibility, but forces universal engineering trackers (GitHub, GitLab, Redmine) through child-process supervision, pipe IPC, cross-process secret passing, and extra helper-binary codesigning/notarization inside macOS `Soma.app`.
   - *Option 4 (Hybrid `TrackerProvider` common protocol inside `somad`, delivered in two stages):* Combines Option 2's zero-IPC compiled ergonomics for Built-in Soma, GitHub, GitLab, and Redmine with Option 3's schema-validated stdio plugin bridge speaking the exact same common tracker protocol.

## Decision

Adopt **Option 4 — a Universal Common Tracker Protocol (`TrackerProvider`) hosted by `somad` in leaf workspace crate `crates/soma-trackers`**, delivered in two clean stages without adding a third daemon:

```mermaid
flowchart TB
  subgraph Clients["TB-1: Clients & Scoped Harnesses"]
    UI["Soma Desktop / Soma TUI / iOS (soma-client)"]
    HARN["Child Coding Harnesses (LocalUnixScoped, env_clear)"]
  end

  subgraph Somad["Soma Node (crates/somad)"]
    AUTHZ["OBO Evaluator & Secret Broker (EffTrackerPerms, 0600/Keychain, T4 Taint)"]
    STORE["EventStore Projection & WAL (Issues + Native Runs/Approvals/Wakeups/Inbox)"]
    COORD["Per-Project Sync Coordinator (Write-Through, ETag/Cursor Poller, Poke Webhooks)"]
    AUTHZ --> STORE
    AUTHZ --> COORD
    COORD <--> STORE
  end

  subgraph Trackers["crates/soma-trackers (Common TrackerProvider Protocol)"]
    SOMA_P["BuiltinProvider (kind = soma)"]
    GH_P["GitHubProvider (kind = github, Stage 1)"]
    GL_P["GitLabProvider (kind = gitlab, Stage 1)"]
    RM_P["RedmineProvider (kind = redmine, Stage 1)"]
    PLUG_P["StdioTrackerProvider (kind = plugin, Stage 2)"]
  end

  UI -->|"Synapse (ServiceKind::Somad + external_trackers)"| AUTHZ
  HARN -->|"ScopedBearer"| AUTHZ
  COORD --> SOMA_P
  COORD --> GH_P -->|"HTTPS (rustls)"| EXT_GH["GitHub Issues (REST v3 + GraphQL v4)"]
  COORD --> GL_P -->|"HTTPS (rustls)"| EXT_GL["GitLab Issues (REST v4 + GraphQL)"]
  COORD --> RM_P -->|"HTTPS (rustls)"| EXT_RM["Redmine (REST JSON API)"]
  COORD --> PLUG_P <-->|"tracker-provider-frame stdio"| EXT_3P["Any Tracker Plugin (Linear, Jira, Custom)"]
```

### 1. Crate Boundary & Staged Topology

- **Single Canonical Task Projection & Native Overlay (`crates/somad`):** `somad` remains the sole owner of the `Sequence(u64)` WAL, cached task/comment projection, workflow engine, and **100% Soma-native overlay state** (agent runs, dense `run_seq` logs, isolated Git worktrees, single-flight approvals, ordered `stage` barriers, `IssueWakeup`s, `.soma/environments.toml` services, cross-bot/cross-server handoffs, hop counters, and per-principal `InboxItem`s).
- **Leaf Common-Protocol Crate (`crates/soma-trackers`):** Introduce `crates/soma-trackers` depending solely on `crates/synapse` (`ALLOWED_DEPS["soma-trackers"] = {"synapse"}`, `ALLOWED_DEPS["somad"] = {"synapse", "engram-client", "soma-trackers"}`). Neither clients (`soma-desktop`, `soma-tui`), SDKs (`soma-client`, `engram-client`), `engram`, nor `heme` may depend on `soma-trackers`.
- **Stage 1 — Compiled First-Party Adapters:** Ship in-process Rust implementations of `TrackerProvider` inside `crates/soma-trackers` using shared `tokio` + `rustls` pools and in-memory secret handling for:
  - **`kind = "soma"`** (Default when `[projects.<slug>.tracker]` is omitted): pure local `EventStore` authority with zero network calls and zero config in `mode = "personal"`.
  - **`kind = "github"`**: GitHub Issues (REST v3 + GraphQL v4).
  - **`kind = "gitlab"`**: GitLab.com and self-managed GitLab Issues (REST v4 + GraphQL).
  - **`kind = "redmine"`**: Redmine (REST JSON API).
- **Stage 2 — Universal Out-of-Process Plugin Bridge:** Ship `StdioTrackerProvider` (`kind = "plugin"`) inside `crates/soma-trackers`, speaking the **exact same common protocol** over Synapse 4-byte big-endian length-prefixed UTF-8 JSON stdio frames (`crates/synapse/schema/tracker-provider-frame.schema.json`, `.ael/system.k` interface `tracker_provider_protocol`) to an `env_clear()`-scrubbed, process-group-supervised child executable (`SIGTERM -> 250 ms -> SIGKILL`). Any external or internal task manager can integrate in any language without recompiling `soma`.
- **Per-Project Mixed Backends:** Projects within the same workspace may freely mix `soma`, `github`, `gitlab`, `redmine`, and `plugin` bindings.

### 2. Universal Common Tracker Protocol & Capability Negotiation

Every compiled adapter and stdio plugin implements one normalized contract (`describe`, `pull_delta`, `get_task`, `create_task`, `update_task`, `transition_task`, `add_comment`, `set_relations`, and webhook verification) over canonical types (`NormalizedTask`, `NormalizedComment`, `NormalizedRelation`, `SyncDeltaPage`, `MutationReceipt`) and negotiates explicit `TrackerCapabilities` during `describe` so `somad` and clients degrade predictably when a backend lacks a native feature:

| Capability Flag | Meaning | Graceful Degradation When `false` |
| --- | --- | --- |
| `native_threads` | Native multi-reply discussion threads on an issue. | Flatten replies into top-level comments prepending a concise parent quote and `<!-- soma-parent: <ext_comment_id> -->` so Soma reconstructs threads while upstream Markdown stays clean. |
| `scoped_labels` | Server-enforced mutually exclusive key-scoped labels (e.g., GitLab Premium/Ultimate `status::*`). | Pair with explicit `status_mode`: `"emulated_labels"` uses targeted per-label add/remove (never full-list replacement) while preserving unrelated labels and reconciling conflicting status labels to `sync_state = "conflict"`; `"binary_only"` restricts transitions to open/closed. |
| `custom_statuses` | Native multi-state workflow status field beyond binary open/closed. | Pair with explicit `status_mode`: `"native_scoped_labels"` / `"emulated_labels"` allow intermediate columns while open; `"binary_only"` projects read-only binary status without provider branching. |
| `sub_issues` | Native parent/child issue hierarchy. | Store `parent_id` in `somad`'s local overlay (with optional Markdown tasklist reference) while preserving Soma `stage` barriers. |
| `blocking_relations` | Native `blocks` / `is_blocked_by` dependency edges. | Store `blocked_by: Vec<IssueId>` in `somad`'s local overlay (enabling cross-project and cross-tracker dependency barriers regardless of upstream tier). |
| `private_notes` | Confidential/internal comments hidden from public issue readers. | **Fail closed** (`ErrorCode::UnsupportedCapability`) on outbound internal/restricted-note writes rather than posting confidential content publicly. |
| `optimistic_lock` | Native upstream compare-and-swap version check returned and enforced by the API (e.g., Redmine only when a deployment exposes and enforces `lock_version`). | Enforce serialized per-issue pre-mutation freshness verification against `last_synced_upstream_version` (`updated_at` / `updated_on` / `ETag`) in `somad`, returning `ErrorCode::RevisionConflict` on drift. |
| `webhooks` | Authenticated inbound webhook signature/token verification for poke-then-pull wakeups. | Rely purely on adaptive conditional polling (`ETag` / `updated_after` / `updated_on`). |

### 3. Canonical First-Party & Plugin Mapping Contract

1. **Immutable Soma `IssueId` vs. Display `IssueKey` & `external_ref`:**
   - Each newly seen external issue derives its initial genesis `IssueId` deterministically as `UUIDv5(NAMESPACE_SOMA_TRACKER, "<tracker_uuid>:issue:<upstream_id>")` (GitHub GraphQL `node_id` / repo database ID, GitLab `issue.id`, Redmine `issue.id`, plugin `external_id`). Thereafter, a **durable, WAL-backed external-ID alias table** persisted in `~/.local/state/soma/` (never disposable `~/.cache/soma/`) is authoritative for resolving upstream IDs to Soma `IssueId`s. Wiping `~/.cache/soma` never orphans runs, logs, worktrees, approvals, or inbox items.
   - **Order-independent GitLab move reconciliation:** Because GitLab closes the original issue (e.g., `id: 101`, setting `moved_to_id: 202`) and creates a **new copy** (`id: 202`) in the destination project, the global `issue.id` does **not** survive a move. Reconciliation works identically across project bindings regardless of poll arrival order:
     - *Source observed first (`101` with `moved_to_id: 202`):* record `(tracker_uuid, "202") -> canonical_id(101)` in the durable alias table so the later destination poll updates the existing `IssueRecord` in place.
     - *Destination observed first (`202` before `101`'s `moved_to_id`):* `202` may tentatively materialize as `provisional_id`. When the source poll later observes `101 -> moved_to_id: 202`, `somad` commits an atomic **alias-merge WAL batch** recording `(tracker_uuid, "202") -> canonical_id(101)`, reparenting overlay state (`TaskRunRecord`, `ApprovalRecord`, `IssueWakeup`, comments, `InboxItem`s) onto `canonical_id(101)`, and keeping `provisional_id` as a forwarding tombstone alias so prior `GetIssue` links still resolve.
   - Issues retain standard Soma `IssueKey`s (`GH-42`, `GL-42`, `OPS-1084`) alongside `external_ref { provider, external_id, display, url }` (`odonckers/soma#42`, `group/project#42`, `#1084`).
2. **GitHub Issues (`kind = "github"`):**
   - **Workflow default (Tier A, zero setup):** `state` (`open`/`closed`) + **emulated** `status:*` labels (`scoped_labels = false`; `status:in-progress`, `status:in-review`, `status:blocked`; bare `open` → `todo`; `closed` with `state_reason: completed` → `done`, `not_planned` → `cancelled`). Transitions MUST add the target `status:*` label and delete only prior `status:*` labels individually—**never** calling `PUT /issues/{n}/labels` full-list replacement—so unrelated labels added concurrently (e.g., `bug`) are preserved. Conflicting multiple `status:*` labels mark `sync_state = "conflict"` and withhold `starts_run_on_enter` dispatch until reconciled. **Opt-in Tier B:** GitHub Projects v2 GraphQL `SingleSelectField` (`Status`).
   - **Hierarchy, relations, comments & auth:** Sub-Issues API (tasklist fallback), issue dependencies (`blocked_by`), flat `/issues/{n}/comments` (`native_threads = false`, `private_notes = false`), GitHub App installation short-lived single-repo `ghs_` tokens (recommended) or `0600`/Keychain PAT (`ghp_` / `github_pat_`), `If-None-Match: <ETag>` polling + optional `X-Hub-Signature-256` HMAC poke-then-pull webhook.
3. **GitLab Issues (`kind = "gitlab"`):**
   - **Workflow default (Tier A):** `state` (`opened`/`closed`) + `status::*` labels (`status::in-progress`, `status::in-review`, `status::blocked`; bare `opened` → `todo`; `closed` + `state_event` / `status::cancelled` or duplicate closure → `done` / `cancelled`). Native server-enforced scoped-label exclusivity (`scoped_labels = true`) applies **only on GitLab Premium/Ultimate**; on **GitLab Free/CE**, `scoped_labels = false` and adapters emulate transitions via targeted add/remove while preserving unrelated labels and reconciling conflicting `status::*` labels to `sync_state = "conflict"` before auto-dispatch. **Opt-in Tier B:** GitLab Issue Board list mapping or Work Items status widget.
   - **Identity & references:** Project path + project-scoped `iid` display (`group/project#42`) backed by genesis `issue.id` + durable `moved_to_id` alias-merge reconciliation across project bindings (see item 1 above).
   - **Threading & internal notes:** Native `/projects/:id/issues/:iid/discussions` (`native_threads = true`, `discussion_id` + `note_id`) and confidential internal notes (`internal = true`, `private_notes = true`), clamping inbound `internal = true` notes in `somad` to principals holding `TrackerPerm::Write` (or configured `private_notes_circles`).
   - **Hierarchy, relations, priority & sync:** Work Items parent / Epic parent (`sub_issues = true`), `/issues/:iid/links` (`link_type = "blocks" | "is_blocked_by"`, falling back gracefully to Soma's local `blocked_by` overlay when a GitLab Free/CE instance rejects blocking link types), `priority::*` scoped labels or `weight`/`severity` mapping, PAT / Project Access Token / OAuth secret hygiene (`glpat-`, `gloas-`, `gldt-` redaction), and `If-None-Match` + `updated_after` conditional polling + optional constant-time `X-Gitlab-Token` poke-then-pull webhook.
4. **Redmine (`kind = "redmine"`):**
   - Native `/issue_statuses.json` `status_id` table mapping (`custom_statuses = true`), `/enumerations/issue_priorities.json` `priority_id` mapping, `journals[]` (`notes` → `IssueComment`, `private_notes = true`, property-only `details` → `ActivityEntry`), `parent_issue_id` (`sub_issues = true`), `/issues/{id}/relations.json` (`blocks` / `precedes`), partial field updates preserving unmapped custom fields/trackers, API key / `X-Redmine-Switch-User` / per-principal auth, and `updated_on=>=<iso_cursor>` delta polling + optional shared-token poke webhook.
   - **Optimistic locking default (`optimistic_lock = false`):** Stock Redmine's REST API serializers (`index.api.rsb` / `show.api.rsb`) omit `lock_version`, so Redmine defaults to `somad`'s serialized per-issue pre-mutation freshness check (`updated_on` / `ETag` drift → `revision_conflict`). `optimistic_lock = true` (`409 Conflict` CAS) MUST only be enabled for deployments verified to both return and enforce `lock_version`.
5. **Split Assignee Authority & Soma-Quiet Upstream Default:**
   - Human assignees map bidirectionally via `[principals.<slug>.external]` (bound by immutable upstream user IDs). **Bot assignment (`bot_assignee: Option<BotId>`) is authoritative in Soma's local overlay**, requiring zero paid per-bot seats on GitHub, GitLab, or Redmine.
   - **Soma-quiet by default (`post_run_summary_comment = false`):** Runs, streaming logs, worktrees, approvals, and wakeups remain 100% in Soma's local overlay. Only explicit issue comments and opt-in per-project final run delivery summaries (`post_run_summary_comment = true`) post upstream.

### 4. Write Consistency, Sync, & Security Invariants

- **Write-Through Default & Durable Create Correlation (`write_mode = "write_through"`):** Outbound `CreateIssue` and `TransitionIssue` confirm upstream (`5s` deadline) **before** committing `somad`'s WAL batch and dispatching `starts_run_on_enter`, preventing orphan runs when upstream rejects a transition (`403`/`409`/`422`). Because trackers like GitHub lack create idempotency keys and `somad` keys commands by `(principal, command_id)` inside the final batch (`crates/somad/src/store.rs`), `CreateIssue` uses a **two-phase durable intent record**:
  1. Persist `ExternalCreateIntent { intent_id, principal_id, command_id, request_digest, tracker_alias, project_id, correlation_marker, draft, state: "in_flight" }` (with `draft` storing the full redacted create payload: `title`, `description`, `priority`, `parent_id`, `stage`, `status`, `labels`, and assignees) to the WAL **before** calling `create_task`. Derive `correlation_marker` uniquely per intent as `UUIDv5(NAMESPACE_SOMA_TRACKER, "<tracker_uuid>:<project_id>:<principal_id>:<command_id>")` (embedded as `<!-- soma-intent:<uuid> -->` or a provider-native correlation field) so two principals reusing the same valid `command_id` can never collide.
  2. On confirmation, commit `IssueCreated` + `CommandRecorded` + intent `state: "committed"`. On explicit upstream rejection (`400`/`403`/`404`/`422`), mark intent `state: "rejected"`. On timeout, dropped acknowledgement, or daemon restart while `state == "in_flight"`, transition to `state: "unknown_outcome"`. Retries or sync MUST NOT blindly repost `create_task`: `somad` requires **exactly one** verified upstream match on `(tracker_alias, project_id, correlation_marker)` not already claimed by another `intent_id` (zero or multiple matches stay `unknown_outcome`).
  3. Operators inspect and resolve pending intents over Synapse (`list_create_intents` / `resolve_create_intent`: `attach_existing`, `confirm_not_created_and_retry`, `discard`). Transitions out of `unknown_outcome` execute as one **atomic single-writer CAS** shared with automatic reconciliation: `confirm_not_created_and_retry` atomically records the discarded intent, one successor `ExternalCreateIntent` (carrying a fresh `intent_id`, `command_id`, `correlation_marker`, and the durable `draft`), and the resolution receipt before posting upstream. A concurrent or stale resolution returns `revision_conflict` (never posting a duplicate).
  Per-project `write_mode = "offline_outbox"` remains opt-in for queueing human comments/edits as `sync_state = "pending_push"` while still holding `starts_run_on_enter` until upstream confirmation succeeds.
- **Inbound Poke-Then-Pull & Rate-Limit Backpressure:** Adaptive conditional polling (`15–30s` active, `2–5 min` idle) is the zero-port default. Optional webhooks act **solely** as authenticated dirty-bit wakeups triggering an immediate authenticated pull—never trusting raw webhook JSON as state truth. Per-tracker token buckets expose `TrackerHealth` (`online`, `syncing`, `rate_limited`, `auth_failed`, `offline`) and manual idempotent `SyncProject` over Synapse capability `"external_trackers"`.
- **Three Mandatory Security Invariants:**
  1. **`INV-TRACKER-OBO` (`tracker_obo_monotonic_intersection`):** Extend `CompiledPolicy` with `TrackerPerm = { read, comment, write, admin }` evaluated via `EffTrackerPerms(t) = actor ∩ delegators ∩ viewers ∩ workspace ∩ peer_ceiling ∩ credential_ceiling` (`peer_ceiling` defaults to `∅` across `PeerTls`; bot turns require `EffectiveTier >= act` for outbound mutations).
  2. **`INV-TRACKER-SECRET-HYGIENE` (`tracker_secret_hygiene`):** Forbid plaintext secrets in `somad.toml` (`0600` owner-only file or OS Keychain references only); never export tracker tokens into child coding-harness environments (`env_clear()`); deliver stdio plugin credentials only over stdin initialization frames (never CLI `argv`); redact `ghp_`, `ghs_`, `gho_`, `ghu_`, `github_pat_`, `glpat-`, `gloas-`, `gldt-`, and loaded secret values across logs, WAL events, and errors.
  3. **`INV-TRACKER-UNTRUSTED-TAINT` (`tracker_untrusted_external_taint`):** Stamp inbound external issues/comments/transitions from unmapped or unauthorized external authors as `IntegrityTier::T4UntrustedExternal`. `T4UntrustedExternal` inputs never auto-start runs, never satisfy `BotCapTier::Approve`, and taint any subsequently human-started turn via `TaintLabel::observe_input` so Engram blocks unapproved shared-mind or skill promotions.

## Consequences

### Positive

- Every client and bot drives Built-in Soma, GitHub Issues, GitLab Issues, Redmine, and arbitrary stdio tracker plugins identically over Synapse `ServiceKind::Somad` with `< 1 ms` local reads, sparse `Sequence(u64)` replay, and atomic transition-to-run WAL commits.
- First-party GitHub, GitLab, and Redmine adapters compile directly into the single `soma` binary (`Soma.app` requires zero extra helper daemons or notarized binaries), while `StdioTrackerProvider` opens the ecosystem to any task manager in any language without recompiling `soma`.
- Explicit capability negotiation (`TrackerCapabilities`), Soma-quiet defaults, and OBO + `T4UntrustedExternal` quarantine protect upstream trackers from agent spam, confused-deputy privilege laundering, and public-repo prompt-injection auto-execution.

### Trade-offs & Negative

- `somad` owns a per-project sync coordinator, durable external-ID alias map (`~/.local/state/soma/`), and disposable conditional-fetch cache (`~/.cache/soma/trackers/`).
- `write_through` transitions add one bounded upstream HTTPS round-trip (`<= 5s`) on user/agent status moves for externally backed projects and reject transitions with `Unavailable` when the upstream tracker is unreachable (preserving client drafts cleanly).
- Trackers lacking native `optimistic_lock` (`optimistic_lock = false`, such as GitHub/GitLab REST PATCH) rely on serialized per-issue pre-mutation freshness checks (`updated_at` / `ETag`) rather than server-atomic HTTP `If-Match` precondition headers.
