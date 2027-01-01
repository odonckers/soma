# Pairing Mode & Multi-Human Agent Group Chat Specification

| Field | Value |
| --- | --- |
| **Spec ID** | `SOMA-SPEC-PAIRING-CHAT` |
| **Version** | `1.0.0` |
| **Status** | Living Specification |
| **Governing ADRs** | [ADR-0003](../adr/0003-synapse-open-wire-protocol.md), [ADR-0005](../adr/0005-engram-dual-scope-documents-and-vaults.md), [ADR-0006](../adr/0006-circles-vaults-obo-federated-authorization.md), [ADR-0007](../adr/0007-apple-first-local-node-and-tailscale-networking.md), [ADR-0008](../adr/0008-cognitect-adrs-and-openid-living-specifications.md), [ADR-0009](../adr/0009-glass-box-xdg-and-zero-friction-ux.md), [ADR-0013](../adr/0013-pairing-mode-multi-human-group-chat.md), [ADR-0015](../adr/0015-glass-box-lightweight-ontology-in-engram-vaults.md) |
| **Normative References** | RFC 2119, RFC 8174, [`.ael/system.k`](../../.ael/system.k), [synapse.md](../protocol/synapse.md), [authorization.md](authorization.md), [onboarding-discovery.md](onboarding-discovery.md), [terminology.md](terminology.md), [soma-clients.md](../design/soma-clients.md) |

This document specifies **Pairing Mode / Multi-Human + Agent Group Chat** on a shared **Soma Node** (`soma` / `somad`), allowing multiple authenticated humans to collaborate live in a single session alongside one or more agents with real-time presence, deterministic turn-taking, roster-bound approvals, and zero private Vault leakage.

> **Scope note:** Wire methods, events, and `SessionKind::GroupRoom` structures specified in Section 5 are **proposed Synapse v0.1+ negotiated extensions** (`"group_chat_pairing"` on `ServiceKind::Somad`). All JSON examples use ```` ```json ```` fences until implemented in `crates/synapse`, `crates/somad`, `crates/engram`, `crates/soma-client`, `apps/desktop`, and `apps/tui`. Unnegotiated callers MUST fail closed with `ErrorCode::UnsupportedCapability`.

## Requirements Notation

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as shown here.

---

## 1. Overview, Topology & Architectural Invariants

### 1.1 Single-Owner Authority Split

Pairing Mode preserves Soma's strict single-owner split (`ADR-0003`, `ADR-0005`, `ADR-0006`):

1. **`somad`** exclusively owns `SessionKind::GroupRoom` records, authoritative human member rosters `M_humans(R)`, live ephemeral presence (`RoomPresence`), turn-taking queues, in-flight cancellation, group approval gates, `HarnessSessionBinding` rotation, and minting Ed25519-signed `ScopeAssertion` envelopes (`TTL <= 60s`).
2. **`engramd`** remains **stateless with respect to rooms**. It verifies `somad`'s `ScopeAssertion`, intersects local Vault ceilings, and enforces 4-stage `admit_record` pre-retrieval filtering using the room's full viewer set `channel_viewers = V(R)`.
3. **Soma Clients** (`apps/desktop`, `apps/tui`, upcoming iOS) hold zero client-only room state, membership lists, or local permission caches.

### 1.2 Three Authenticated Human Entry Paths (`ADR-0007`)

A room-owning Soma Node `Host_A` MUST authenticate every human participant as an exact cryptographic `Principal = (issuer_host_id, Human, PersonId)` across all three supported entry paths without violating `ADR-0007`:

| Entry Path | Transport | Identity Mapping on `Host_A` | `Approve` Eligible? |
| --- | --- | --- | --- |
| **Local Host Operator** | `LocalUnixOwner` on `Host_A` | `Principal(Host_A, Human, owner_id)` | Yes (if Circle/policy permits) |
| **Direct Paired / OIDC Device** (iOS `OOS-19`, tablets, remote `soma-tui`) | `PairedTls` on `Host_A` | Extend `CreatePairingCode` and `PairedDeviceRecord` (`devices.json`, `0600`) with explicit `person_id: PersonId` referencing a declared `[principals.<slug>]` human (`mode = "personal"` defaults to `owner_id`; `mode ∈ {"standard", "organization"}` requires explicit `person_id` or verified OIDC `(oidc_issuer, oidc_sub)` mapping). Populate `ConnectionContext { principal_uuid: person_id, principal_id: "human:<slug>" }` while retaining `device_id` for per-device revocation. | Yes (local human on `Host_A`, if Circle/policy permits) |
| **Remote Workstation Collaborator** (`Soma Desktop` / `Soma TUI` on `Host_B`) | Local `somad` (`Host_B`) → Tailscale `PeerTls` (`ALPN synapse-peer/1`, `PeerAction::GroupChat`) → `Host_A` | Pinned `(Host_B, Human, person_B)`. `Host_B`'s Desktop attaches strictly to its local `somad`, preserving `ADR-0007`. Subject to `PeerMaxTier <= act`, `inbound_grant.vault_ceiling` (default `{}`), and `peer_tainted` on peer-contributed turns. | **No** (never satisfies `Host_A`'s local-human-only `Approve` gate) |

### 1.3 Architectural Invariants

- **`INV-PAIR-01` (Full Roster Viewer Set):** Every `GroupRoom` turn, priming request, document read, terminology lookup, or tracker call MUST set `AuthContext.channel_viewers` to the **full non-revoked human room roster** $V(R) = M_{\text{humans}}(R)$ (plus any active read-only `Observer` subscribers $O_{\text{live}}(R)$)—never `{caller}` alone and never online-only sockets `P_online`. Empty `V(R)` MUST fail closed (`EffectiveTier = none`, `EffVaultPerms = ∅`).
- **`INV-PAIR-02` (Session & Sandbox Isolation on Narrowing):** `HarnessSessionBinding::can_resume` MUST require **`current_viewers.is_subset(&self.conf_audience)`** ($V_{\text{now}} \subseteq A_{\text{bound}}$). Sandbox working directories MUST be isolated by `(thread_id, bot_id, audience_hash(V_now))`. `StandingHashCache` MUST be keyed by `(HostId, BotId, Option<String>, session_or_audience_key)` and MUST send `standing_hash: None` whenever `resume_session_id.is_none()`.
- **`INV-PAIR-03` (Pre-Join Transcript & In-Flight Turn Isolation):** `GroupRoom` MUST default to `history_visibility = "from_join"`. Every committed `TurnRecord` MUST carry `(roster_revision, conf_audience)`. History queries, snapshots, and LLM prompt assembly MUST exclude turns where $V_{\text{now}} \nsubseteq t.\text{conf\_audience}$ unless explicitly widened by human `ApprovalAttestation` (`gate = "widen_room_history"`). When a joining member narrows `V_new` below an in-flight or queued turn's `turn_conf_audience`, `somad` MUST immediately cancel that turn and suppress its auto-capture.
- **`INV-PAIR-04` (Narrow-by-Default Write-Back):** Automatic post-turn `remember` (`MemoryKind::Episode`) writes ONLY to the executing bot's private `agent_mind` (`vault:mind-<bot_uuid>`) with server-bound `RecordAudience::Principals { ids: A_turn }`, hard-refused if `peer_tainted` or secret-flagged. Any promotion to `shared_mind`, `workspace_docs`, or `mounted_dir` follows `authorization.md` §4.4.
- **`INV-PAIR-05` (Dual-Channel Persistence & Ephemeral Presence):** Room membership, `roster_revision`, turns, queue transitions, cancellations, and approvals MUST persist in `events.wal.jsonl` under `Sequence(u64)`. Ephemeral `RoomPresence` frames MUST NOT call `fsync` or advance `Sequence(u64)`.
- **`INV-PAIR-06` (Local-Human Roster-Bound Approvals):** Group-room approvals MUST require an authenticated local human `Operator` (`LocalUnixOwner` or `PairedTls`, never `PeerTls` or `Bot`) satisfying `GrantTier == Approve`, `bot.approvers`, `vault.required_approver_circles`, and exact match on `(payload_sha256, bound_policy_generation, bound_roster_revision)`.
- **`INV-PAIR-07` (Oracle-Free Scope Summary):** `RoomScopeSummary` returned to a caller MUST disclose only Vaults present in `Grants(caller) ∩ Grants(room_bots)` that are excluded by the room intersection—never the names, count, or existence of another human's private Vaults.

---

## 2. Room Data Model, Membership Roles & Glass-Box Persistence

### 2.1 `SessionKind::GroupRoom` Schema

`GroupRoom` extends `SessionKind` (`crates/synapse/src/somad/mod.rs`):

| Field | Type | Description |
| --- | --- | --- |
| `session_id` | `SessionId` | Stable room session identifier. |
| `thread_id` | `ThreadId` | Canonical transcript thread bound to the room. |
| `workspace_id` | `Option<WorkspaceId>` | Optional owning Workspace scope (`can_view_workspace` enforced for all members). |
| `project_id` | `Option<ProjectId>` | Optional owning Project scope (`can_view_project` enforced for all members). |
| `title` | `String` | Display title of the room (`1..=160` Unicode scalar values). |
| `host_id` | `HostId` | Authoritative room-owning Soma Node. |
| `created_by` | `PrincipalRef` | Human principal that created the room. |
| `roster_revision` | `u64` | Strictly monotonic counter incremented on every human/bot add, role change, leave, or kick (starts at `1`). |
| `settings_revision` | `u64` | Strictly monotonic counter incremented on every `update_group_room` settings mutation (`title`, `trigger_mode`, `lead_bot_id`, `archived`; starts at `1`), separate from `roster_revision` per `synapse.md` §5. |
| `trigger_mode` | `RoomTriggerMode` | `"mention_only"` (default for `>= 2` humans or `>= 2` bots) \| `"lead_auto"` (active pairing with `lead_bot_id`). |
| `lead_bot_id` | `Option<BotId>` | Required when `trigger_mode == "lead_auto"`; MUST belong to `bot_participants`. |
| `history_visibility` | `HistoryVisibilityMode` | `"from_join"` (default, mandatory for new rooms) \| `"full_room_history"` (only via explicit widening approval). |
| `human_members` | `Vec<RoomHumanMember>` | Authoritative non-revoked human roster `M_humans(R)`. |
| `bot_participants` | `Vec<RoomBotMember>` | Authorized bots invited to the room. |
| `archived` | `bool` | Archived rooms reject new messages and presence updates; read history remains ACL-filtered. |

Each `RoomHumanMember` stores: `principal: PrincipalRef`, `role: RoomRole` (`Owner` | `Member` | `Observer`), `join_sequence: u64`, `added_by: PrincipalRef`, and `joined_at: String` (RFC 3339 UTC). Each `RoomBotMember` stores: `bot_id: BotId`, `added_by: PrincipalRef`, and `effective_room_tier: BotCapTier` (server-recomputed on every roster or policy change).

### 2.2 Membership Roles & Admission Preconditions

| Role | Can View Transcript (`from_join`) | Can Send / Invoke Bots | Can Add/Remove Members | Can Change `trigger_mode` / Archive | Included in `V(R)`? |
| --- | --- | --- | --- | --- | --- |
| `Owner` | Yes | Yes | Yes (cannot leave room ownerless) | Yes | Always (durable `M_humans(R)`) |
| `Member` | Yes | Yes | No (may self-leave) | No | Always (durable `M_humans(R)`) |
| `Observer` | Yes (while subscribed) | No | No (may self-leave) | No | While active (`O_live(R)`) **and** if persisted in `M_humans(R)` |

On `create_group_room`, `add_room_member`, and `add_room_bot`, `somad` MUST verify before committing the WAL event:

1. If `workspace_id` or `project_id` is set, every member in `M_humans(R)` satisfies `can_view_workspace` / `can_view_project`.
2. Every bot in `bot_participants` is NOT `contact = "internal"` (`INV-AUTH-08`).
3. Every `Owner` / `Member` holds `GrantTier(u, B) >= chat` for each room bot `B` (`>= observe` when `role == Observer` or when no bots are attached yet).
4. Peer-proxied `PeerTls` members satisfy an active bilateral peer grant with `PeerAction::GroupChat`.

### 2.3 Glass-Box Persistence (`ADR-0009`)

- **Optional declarative templates:** Operators MAY pre-declare reusable rooms under `[rooms.<slug>]` in `$XDG_CONFIG_HOME/soma/somad.toml` (mode `0600`).
- **Dynamic runtime rooms:** Rooms created or mutated over Synapse persist durably in `$XDG_STATE_HOME/soma/events.wal.jsonl` and `$XDG_STATE_HOME/soma/snapshot.json` under `Sequence(u64)`.
- **Audience-isolated harness sandboxes:** Scratch directories for group rooms live at `sandboxes/thread-<thread_id>/bot-<bot_id>/aud-<audience_hash>` so switching viewer sets never leaks prior scratch files across audiences.

---

## 3. Multi-Human OBO Intersection, Engram Priming & Write-Back Security

### 3.1 Exact Effective-Scope Equations

For every bot turn, priming call, document lookup, terminology/ontology lookup (`ADR-0015`), or tracker operation (`ADR-0010`) executing in room `R`, `somad` sets `V(R) = M_humans(R) ∪ O_live(R)` and evaluates:

```text
EffectiveTier(A, D, V(R), B) = min(
    A.tier_ceiling,
    min_{d in D} GrantTier(d, B),
    min_{u in V(R)} GrantTier(u, B),
    PeerMaxTier(G_peer)
)

EffVaultPerms(v) = Norm(
    Grants(A)[v]
    ∩ ⋂_{d in D} Grants(d)[v]
    ∩ ⋂_{u in V(R)} Grants(u)[v]
    ∩ WsCeiling(W, v)
    ∩ PeerCeiling(G_peer, v)
    ∩ LocalVaultCeiling(v)
)
```

where `Norm(P)` enforces `prime ∈ P => read ∈ P` and `v.read_only => P ⊆ {read, prime}`. `EffTrackerPerms(t)` applies the identical `V(R)` substitution per `authorization.md` §3.2. If `V(R)` is empty, `EffectiveTier = none` and `EffVaultPerms(v) = ∅`.

### 3.2 Worked 4-Step Proof Table (Family & Federated Org)

Extending Family Worked Example B (`authorization.md` §2.5 / §3.3) and Organization Worked Example C (`authorization.md` §2.6):

| Step | Room Roster `V(R)` & Rev | `EffectiveTier` (`bot:hearth` / `bot:lead`) | `EffVaultPerms` | Mid-Session Isolation Effect |
| --- | --- | --- | --- | --- |
| 1 | `{owen, maya}` (`rev = 1`) | `act` | `parents-finance: {read, prime}`; `family-calendar: {read, prime, write}` | Turns stamped `conf_audience = {owen, maya}`. |
| 2 | `leo` joins → `{owen, maya, leo}` (`rev = 2`) | `chat` (`HarnessPermissionMode::ReadOnly`) | `parents-finance: ∅`; `family-calendar: {read, prime}` | In-flight `{owen, maya}` turn cancelled (`RoomTurnCancelled`); `can_resume` returns `false` (`{owen, maya, leo} ⊄ {owen, maya}`), rotating `external_session_id` + sandbox `cwd`; `StandingHashCache` invalidated (`standing_hash: None`); pre-join turns `1..join_sequence(leo)` withheld from `leo` and post-join LLM context. |
| 3 | `leo` leaves or is kicked → `{owen, maya}` (`rev = 3`) | `act` | `parents-finance: {read, prime}`; `family-calendar: {read, prime, write}` | `leo`'s subscription detached with `ResyncFrame { reason: VisibilityRevoked }` (purging cache/drafts). Subsequent turns recalculate `V(R) = {owen, maya}`. `can_resume` safely permits continuity (`{owen, maya} ⊆ {owen, maya, leo}`) or operator may rotate to widen immediately. |
| 4 | Peer `alex@sec-acme` joins `{dana, sam}` on `core-acme` via `PeerTls` | Clamped `<= act` | Intersected with `inbound_grant.vault_ceiling` (default `{}`) | Peer-contributed turns marked `peer_tainted` (blocks local `agent_mind` auto-capture); `alex@sec-acme` cannot satisfy local-human `Approve` gates. |

### 3.3 Four Hidden Context-Bleed Channels Closed (`INV-PAIR-02`, `INV-PAIR-03`)

1. **Channel A — Harness `--resume` & Sandbox Directory:** `HarnessSessionBinding` MUST store `conf_audience: BTreeSet<String>`. `can_resume` MUST verify `current_viewers.is_subset(&self.conf_audience)`. Adding any viewer outside `conf_audience` forces a fresh `external_session_id` and a new audience-hashed sandbox `cwd`.
2. **Channel B — Pre-Join Transcript & Prompt Context:** Every `GroupRoom` `TurnRecord` stores `(roster_revision, conf_audience)`. Under `history_visibility = "from_join"`, `GetThreadHistory`, `SomadSnapshot::Thread`, and server-assembled LLM transcript history MUST omit any turn `t` where `V_now ⊄ t.conf_audience`. Backfilling pre-join restricted turns (`"full_room_history"`) is audience widening and MUST pass `authorization.md` §4.4 human `ApprovalAttestation` (`gate = "widen_room_history"`), failing closed on `peer_tainted` or unauthorized `restricted_source` turns.
3. **Channel C — In-Flight Streaming Turn Race:** Before admitting a joining member `u_new` to live room fan-out, `somad` MUST inspect all active and queued turns on `thread_id`. Any turn where `V_new ⊄ turn_conf_audience` MUST be cancelled immediately (`CancellationToken::cancel()` → `terminate_process_group`), recorded in `failed_turns`, broadcast as `RoomTurnCancelled { reason: "scope_narrowed_on_member_join" }`, and excluded from post-turn `writeback_turn`.
4. **Channel D — `StandingHashCache` Omission Across Rotation:** `StandingHashCache` MUST be keyed by `(HostId, BotId, Option<String>, String /* external_session_id or audience_hash */)`. Whenever `resume_session_id.is_none()`, `somad` MUST send `standing_hash: None` so `engramd` includes full standing instructions for the fresh session.

### 3.4 Narrow-by-Default Write-Back & Subset Recall (`INV-PAIR-04`)

- Each room turn initializes `TaintLabel.conf_audience` (`A_turn`) to `V(R)` and narrows monotonically on every primed or fetched input (`A_turn' = A_turn ∩ Audience(r)`).
- Automatic post-turn `remember` (`MemoryKind::Episode`) writes **only** to the executing bot's private `vault:mind-<bot_uuid>` (`AgentMind`) with server-bound `RecordAudience::Principals { ids: A_turn }`, hard-refused if `peer_tainted` or if secret scanning matches.
- Under `engramd` Stage 2 `admit_record` (`channel_viewers.is_subset(ids)`), an episode recorded under `{owen, maya}` is recallable in `{owen}`, `{maya}`, or `{owen, maya}`, and automatically invisible (`NotFound` / pruned pre-BM25) in `{owen, maya, leo}` or `{leo}`.
- Any promotion or write to `shared_mind`, `workspace_docs`, or `mounted_dir` (including `upsert_term`) MUST evaluate `authorization.md` §4.4 top-to-bottom.

### 3.5 Oracle-Free Per-Caller `RoomScopeSummary` (`INV-PAIR-07`)

When returning a room snapshot or roster to caller `c`, `somad` computes:

```text
excluded_caller_vaults(c, R) = (Grants(c) ∩ Grants(room_bots)) \ EffRoomVaults(R)
```

where `Grants(room_bots)` is the union of Vault IDs readable by the room's bots (or empty if no bots are attached). `excluded_caller_vaults` MUST NEVER include Vaults that caller `c` does not already hold `read` on, preventing existence oracles for another human's private Vaults.

---

## 4. Turn-Taking, Attribution, Multi-Bot Dispatch & Group Approval Authority

### 4.1 Per-Message Attribution & Structured Mentions

Every `GroupRoom` message is server-stamped with:
- `origin`: authenticated sender `PrincipalRef` (human or bot) + `host_id` + `device_id` (for `PairedTls` audit).
- `mentions`: structured array of `{ kind: "bot" | "human", principal_id }` parsed canonically server-side (`@<bot_slug>`, `@<human_slug>`).
- `reply_to_turn_id`: optional parent turn ID.
- `roster_revision`: the room's `roster_revision` when the message was admitted.
- `dispatch_override`: `"default"` | `"human_only"`.

### 4.2 Trigger Modes & Multi-Bot Fan-Out Guard

| `trigger_mode` | Default When | Bot Invocation Rule | Human-Only Aside |
| --- | --- | --- | --- |
| `"mention_only"` | `>= 2` humans or `>= 2` bots | Invokes only explicitly `@mentioned` room bots (up to `MAX_FANOUT_BOTS_PER_MESSAGE = 4`). | Messages with zero `@bot` mentions stay purely human-to-human. |
| `"lead_auto"` | Optional for single-lead-bot active pairing | Invokes `lead_bot_id` unless the message contains only `@human` mentions or `human_only: true`. | `human_only: true` or `@human`-only aside suppresses `lead_bot_id`. |

Bot-to-bot invocations inside a group room MUST enforce strict hop increment, cycle rejection, and `effective_max_hops` (`INV-AUTH-07`).

### 4.3 Concurrent `Queue`, `Steer`, & `Interrupt`

- **`Queue` (default):** Appends an independent turn carrying `delegators = [sender]` (`hops = 0`). `target_turn_id` MUST be omitted.
- **`Steer`:** Requires an explicit **`target_turn_id: TurnId`** identifying the active turn in `thread_id`. Attaches guidance to that exact turn and **unions** the steering human into that turn's `delegators` set (`D' = D ∪ {steerer}`), so `⋂_{d in D}` monotonically attenuates effective permissions across all steerers.
- **`Interrupt`:** Requires an explicit **`target_turn_id: TurnId`** identifying the active turn in `thread_id`. Cancels that exact turn (`CancellationToken::cancel()`). Allowed ONLY for that turn's initiator `d_0`, a `RoomRole::Owner`, or a local human holding `BotCapTier::Approve` on that turn's executing bot.

When `delivery_mode ∈ {"steer", "interrupt"}`, if `target_turn_id` is missing, unknown, already completed/cancelled, or belongs to a different thread, `somad` MUST reject the request atomically (`ErrorCode::RevisionConflict` for stale/finished or missing target, `ErrorCode::NotFound` for unknown ID) without affecting any other concurrent turn.

### 4.4 6-Check Single-Flight Group Approval Authority (`INV-PAIR-06`)

When a bot proposes a privileged action or `authorization.md` §4.4 promotion in a group room, `somad` issues a single-flight `ApprovalRequest` bound to `bound_roster_revision = room.roster_revision`. Resolving the approval MUST pass all six checks atomically:

1. Caller is an authenticated **local human `Operator`** (`LocalUnixOwner` or `PairedTls` on `Host_A` — never `PeerTls` or `Bot`).
2. Caller holds `GrantTier(caller, bot) == Approve`.
3. Caller satisfies `bot.approvers` Circle membership.
4. For Vault promotions, caller satisfies `vault.required_approver_circles` (when configured) with `read` on source and `write` on target.
5. `payload_sha256`, `bound_policy_generation == current_policy_generation`, AND **`bound_roster_revision == room.roster_revision`** all match (if roster changed, fail closed with `ErrorCode::ApprovalExpired`).
6. If the room or bot configures `require_distinct_approver: true`, caller MUST differ from the turn initiator `d_0` (two-person rule).

Approving one gated action NEVER widens `EffVaultPerms` for subsequent turns beyond `V(R)`.

---

## 5. Synapse Wire Contract (`"group_chat_pairing"` Capability)

### 5.1 Capability Negotiation & Pairing Extension

Servers supporting Pairing Mode advertise `"group_chat_pairing"` on `ServiceKind::Somad` during handshake. Callers targeting a server without `"group_chat_pairing"` MUST fail closed with `ErrorCode::UnsupportedCapability`.

`CreatePairingCode` gains optional fields for non-personal nodes:
- `person_id: Option<PersonId>` (required when `mode ∈ {"standard", "organization"}`; defaults to `owner_id` in `mode = "personal"`).
- `role: Option<ConnectionRole>` (when omitted, inherits the host's `[host].default_device_role`, which itself defaults to `"observer"` per `authorization.md` §2.1). A paired device assigned `"observer"` MUST NOT satisfy the local-human `Operator` approval check (§4.4 check 1) unless explicitly upgraded to `"operator"`.

### 5.2 Proposed `SomadRequest` / `SomadResponse` RPCs

All RPC requests preserve the canonical Synapse v0.1 base envelope (`SomadClientFrame::Request(RequestEnvelope<SomadRequest>)`: `frame: "request"`, `id`, `body.method`, and `command_id` on mutations per `crates/synapse/src/somad/mod.rs` and `synapse.md` §5):

- `create_group_room`: creates a `GroupRoom` with initial `human_members`, `bot_participants`, `trigger_mode`, and `history_visibility` (default `"from_join"`).
- `update_group_room`: updates `title`, `trigger_mode`, `lead_bot_id`, or `archived` (`base_settings_revision: u64` REQUIRED; increments `settings_revision`, returning `ErrorCode::RevisionConflict` on stale revision per `synapse.md` §5).
- `add_room_member` / `update_room_member` / `remove_room_member`: mutates `human_members` with optimistic `base_roster_revision` (supports self-leave and owner kick; returns `ErrorCode::RevisionConflict` on stale revision).
- `add_room_bot` / `remove_room_bot`: mutates `bot_participants` with `base_roster_revision` (returns `ErrorCode::RevisionConflict` on stale revision).
- `get_room_roster`: returns `roster`, `roster_revision`, `settings_revision`, **`trigger_mode`**, **`lead_bot_id`** (all read from the same room snapshot as `settings_revision`), `live_presence`, and caller-decorated `RoomScopeSummary`.
- `set_room_presence`: updates caller's ephemeral activity (`"viewing" | "typing" | "idle"`; client throttle `>= 2s`, server TTL `8s`).
- `send_chat_message` (extended from base `{ command_id, thread_id, text }`): adds `mentions`, `reply_to_turn_id`, `delivery_mode: "queue" | "steer" | "interrupt"`, `target_turn_id: Option<TurnId>` (REQUIRED when `delivery_mode ∈ {"steer", "interrupt"}`), `human_only: bool`, **`expected_roster_revision: u64` (REQUIRED on `SessionKind::GroupRoom` targets; optional on non-group 1:1 sessions)**, and **`expected_settings_revision: u64` (REQUIRED on `SessionKind::GroupRoom` targets)**. Under the room admission lock, `somad` MUST atomically verify **both** `expected_roster_revision == room.roster_revision` and `expected_settings_revision == room.settings_revision` before persisting the message or dispatching any bot. Missing or stale values on a `GroupRoom` MUST be rejected with canonical **`ErrorCode::RevisionConflict`** (`"revision_conflict"`, zero extra fields on `ErrorFrame` per `crates/synapse/src/error.rs` and `synapse.md` §5) with zero message committed and zero dispatch performed. On `ErrorCode::RevisionConflict`, the client MUST call `get_room_roster` to refresh `roster_revision`, `settings_revision`, `trigger_mode`, `lead_bot_id`, and caller-scoped `RoomScopeSummary` from the same snapshot before prompting the user to confirm and resubmit.

```json
{
  "frame": "request",
  "id": 42,
  "body": {
    "method": "send_chat_message",
    "command_id": "01950000-0000-7000-8000-00000000d042",
    "thread_id": "01950000-0000-7000-8000-00000000c100",
    "text": "@hearth summarize the weekend calendar",
    "mentions": [
      { "kind": "bot", "principal_id": "bot:hearth" }
    ],
    "delivery_mode": "queue",
    "human_only": false,
    "expected_roster_revision": 2,
    "expected_settings_revision": 1
  }
}
```

### 5.3 Subscriptions, Replay, Ephemeral Presence & Revocation

Subscribing to `SomadSubscriptionTarget::Thread { thread_id }` returns an extended `SomadSnapshot::Thread` containing `{ session, turns, roster, scope_summary, live_presence, turn_queue }`, with `turns` pre-filtered by the caller's `join_sequence` / `conf_audience`.

- **Durable `SomadEvent` variants (`Sequence(u64)`, WAL `fsync`):** `GroupRoomUpdated`, `GroupRoomRosterChanged`, `TurnCommitted`, `RoomTurnQueueUpdated`, `RoomTurnCancelled`, and `ApprovalUpdated`.
- **Cursor binding:** `CursorBinding` binds both `roster_revision` and `policy_generation`. Sparse `previous -> sequence` replay filters out turns not admissible under the subscriber's current visibility.
- **Ephemeral `SomadServerFrame::RoomPresence` (zero `fsync`):** Pushes `{ frame: "room_presence", thread_id, principal_id, activity, expires_in_ms }` with `expires_in_ms <= 8000`, cleared immediately on send, disconnect, or kick.

```json
{
  "frame": "room_presence",
  "thread_id": "01950000-0000-7000-8000-00000000c100",
  "principal_id": "human:maya",
  "activity": "typing",
  "expires_in_ms": 8000
}
```

- **Credit-gated `TurnDeltaFrame`:** Includes `bot_id` so multi-bot rooms attribute concurrent streaming turns unambiguously.
- **Kick / Leave / Grant-Revocation Tear-Down Sequence:**
  1. Atomically commit `GroupRoomRosterChanged` (`roster_revision += 1`) to WAL.
  2. Detach the removed member's `Thread` subscription immediately and emit `ResyncFrame { reason: VisibilityRevoked }`.
  3. Cancel any in-flight or queued turn initiated by the removed principal (or invalidated by a narrowed join).
  4. When underlying policy/grants changed, bump `policy_generation` and await durable `InvalidatePolicyGeneration` acknowledgement on `engramd`.

---

## 6. Soma Desktop (GPUI) & Soma TUI (Ratatui) Interaction Contract

### 6.1 Max 3-Pane Layout Preservation (`soma-clients.md` §3.7 / §4.1)

Pairing Mode fits cleanly within Soma's maximum 3-pane rule:
- **Sidebar** (`232 pt` Desktop / `22 col` TUI): rooms listed under Chat / Project sessions with participant count pill.
- **Main** (`>= 420 pt` / `>= 54 col`): Group Transcript + Composer header bar + multi-line compose box.
- **Companion / Inspector** (`360 pt` via `⌥⌘B` Desktop / `42 col` via `i` TUI): tabs for **Roster & Scope**, **Thread Replies**, and **Queue / Approvals**.

### 6.2 Composer Header, Scope Badge & Stale-Roster Guard

Directly above the composer input, clients MUST render:
1. **Participant chip strip:** live online/typing/idle indicators (dots in Desktop; `[ONLINE]` / `[TYPING]` / `[OFFLINE]` ASCII markers in TUI / `NO_COLOR`).
2. **Oracle-free effective Vault scope badge:** e.g., `Effective Vaults: family-calendar` plus a caller-only withheld notice (`1 of your vaults excluded for this room` — never naming another human's private Vaults).
3. **Trigger-mode pill & toggle:** `@mention to invoke` vs. `Auto: @hearth`, plus an explicit `Human-only` toggle.
4. **`expected_roster_revision` & `expected_settings_revision` stale-send guard:** If a new human joins or dispatch settings (`trigger_mode` / `lead_bot_id`) change while the user has an unsent draft, display an inline `[SCOPE CHANGED: Leo joined — confirm audience]` or `[DISPATCH CHANGED: Auto @<lead> — confirm]` banner naming the updated lead bot and require confirmation before sending. On `ErrorCode::RevisionConflict`, refresh via `get_room_roster` (which returns `trigger_mode` and `lead_bot_id` from the same snapshot as `settings_revision`) before prompting confirmation.

Every message header shows `Author · @handle@host · timestamp` (plus `[invoked @bot]` when applicable). Roster changes render inline transition dividers (`— Leo joined · Effective Vaults narrowed · rev 2 —`). Approval cards appear inline without stealing focus (`Back` focused first on the two-step review sheet for eligible approvers; read-only lock reason for non-approvers). On `VisibilityRevoked`, clients immediately purge cached room transcripts, presence, and unsent drafts.

### 6.3 Worked ASCII Layouts

**Desktop (`1440×900 pt`):**

```text
+--------------------+----------------------------------------------+------------------------+
| SESSIONS           | Family Trip Planning  [rev 2] [3H · 1B]      | Roster & Scope         |
| > Family Trip (3)  |----------------------------------------------| - Owen (Owner) [ON]    |
|   Work Core (2)    | Owen @owen@home · 11:42 [invoked @hearth]    | - Maya (Member) [TYPE] |
|   Private: Hearth  | @hearth check Saturday museum hours          | - Leo (Member) [ON]    |
|                    | --- Leo joined · rev 2 · Vaults narrowed --- | - @hearth [chat]       |
|                    | @hearth [read-only] · 11:42                  |                        |
|                    | Museum opens 10:00–17:00 on Saturday.        | Excluded (yours):      |
|                    |----------------------------------------------| - parents-finance      |
|                    | [Owen ON][Maya TYPE][Leo ON][@mention mode]  |                        |
|                    | Effective Vaults: family-calendar            | Queue / Approvals (0)  |
|                    | > Write a message... (@bot to invoke)        |                        |
+--------------------+----------------------------------------------+------------------------+
```

**TUI (`80×24`, `NO_COLOR`-safe):**

```text
+-- Sessions --------+-- Family Trip [rev 2] -- [i] Roster --------------------+
| > Family Trip (3)  | Owen @owen: @hearth check Saturday hours                |
|   Work Core (2)    | --- Leo joined [rev 2] · scope narrowed ---             |
|   Private: Hearth  | @hearth [chat]: Open 10:00-17:00 Saturday.              |
|                    |---------------------------------------------------------|
|                    | [OWEN:ON] [MAYA:TYPING] [LEO:ON] [@mention] [human-only]|
|                    | Vaults: family-calendar (1 of yours excluded)           |
|                    | COMPOSE> _  (Ctrl-G send · Esc browse)                  |
+--------------------+---------------------------------------------------------+
```

---

## 7. Security Considerations & Threat Model

| ID | Threat | Attack Vector | Mitigation | Invariant |
| --- | --- | --- | --- | --- |
| `TP-1` | Sender-only `V` confused deputy | Higher-privilege human prompts bot in shared room with `V = {caller}`. | Always set `V(R) = M_humans(R) ∪ O_live(R)`. | `INV-PAIR-01` |
| `TP-2` | Offline-member transcript replay leak | Computing `V` from `P_online` commits private data replayed when offline member reconnects. | Use full durable `M_humans(R)`, never `P_online`. | `INV-PAIR-01` |
| `TP-3` | Post-join `--resume` & sandbox `cwd` bleed | Adding lower-privilege human passes legacy `bound.is_subset(current)` check and reuses LLM context/files. | Invert `can_resume` to `V_now ⊆ conf_audience`; hash sandbox `cwd` by `audience_hash`; reset `StandingHashCache`. | `INV-PAIR-02` |
| `TP-4` | Pre-join transcript exfiltration via prompt | Bot quotes earlier `{owen, maya}` turn in response to `{owen, maya, leo}` prompt. | `from_join` default; stamp `(roster_revision, conf_audience)` on every turn; filter snapshot/history/LLM context. | `INV-PAIR-03` |
| `TP-5` | Mid-turn streaming join race | `AddRoomMember(leo)` commits while `{owen, maya}` turn is still streaming deltas. | Immediately cancel narrowed in-flight/queued turns and suppress auto-capture before admitting `leo` to fan-out. | `INV-PAIR-03` |
| `TP-6` | Compose TOCTOU (`expected_roster_revision` / `expected_settings_revision`) | Guest joins, or owner switches `trigger_mode` / `lead_bot_id`, right as human hits Send on a plain message, or client omits either revision. | Both `expected_roster_revision` and `expected_settings_revision` are REQUIRED on `GroupRoom` sends and checked atomically under the room admission lock; missing or stale values return `ErrorCode::RevisionConflict` (client refreshes via `get_room_roster`) with zero message or dispatch committed. | `INV-PAIR-01`, `INV-PAIR-03` |
| `TP-7` | Cross-viewer Vault existence oracle | Scope badge reveals names or count of another human's private Vaults. | `excluded_caller_vaults` intersects `Grants(caller)` strictly. | `INV-PAIR-07` |
| `TP-8` | `PeerTls` / `chat`-tier approval or cancel abuse | Remote peer or non-owner attempts to approve a gated action or cancel/steer another member's turn ambiguously. | 6-check local-human `Approve` bound to `bound_roster_revision`; `Steer`/`Interrupt` require explicit `target_turn_id`, checking authority on that exact turn and rejecting stale/finished targets. | `INV-PAIR-06` |

---

## 8. Conformance & Verification Matrix

| Invariant | Verification Target | Owning Crate(s) | Required Assertions |
| --- | --- | --- | --- |
| `INV-PAIR-01` | Full-roster `V(R)` & offline-member replay test | `crates/somad`, `crates/engram` | Priming under `{owen, leo}` with `leo` offline excludes `parents-finance`; empty `V(R)` fails closed. |
| `INV-PAIR-02` | Harness `can_resume`, sandbox `cwd`, & `StandingHashCache` test | `crates/somad` | Join `{owen, maya} -> {owen, maya, leo}` forces `can_resume == false`, new `cwd`, and `standing_hash: None`. |
| `INV-PAIR-03` | `from_join` filter & mid-turn narrowing cancel test | `crates/somad`, `crates/synapse` | Pre-join restricted turns omitted from `leo`'s history and prompt; in-flight turn cancelled with `writeback_turn` suppressed. |
| `INV-PAIR-04` | Narrow-by-default episode write-back & subset recall test | `crates/somad`, `crates/engram` | `{owen, maya}` episode recalled in `{owen}` / `{maya}` / `{owen, maya}`, returns `NotFound` in `{owen, maya, leo}`; `peer_tainted` refused. |
| `INV-PAIR-05` | Dual-channel WAL, `settings_revision`, & ephemeral `RoomPresence` test | `crates/somad`, `crates/synapse` | Typing heartbeats produce zero WAL appends / `fsync`s and expire within `8s`; concurrent `update_group_room` title edits from `settings_revision = 1` commit the first and reject the second with `ErrorCode::RevisionConflict`. |
| `INV-PAIR-06` | 6-check group approval, device role inheritance, & `target_turn_id` test | `crates/somad` | `PeerTls`, `Bot`, and omitted-role `PairedTls` devices inheriting `default_device_role = "observer"` are rejected on `Approve`; roster change returns `ApprovalExpired`; `require_distinct_approver` rejects initiator self-approval; `Steer`/`Interrupt` require explicit active `target_turn_id` and reject stale/missing targets with `ErrorCode::RevisionConflict` / `NotFound` without affecting other turns. |
| `INV-PAIR-07` | Oracle-free `RoomScopeSummary` & required `expected_roster_revision` / `expected_settings_revision` test | `crates/somad`, `crates/soma-client`, `apps/desktop`, `apps/tui` | `excluded_caller_vaults` never leaks other humans' private Vault names/counts; missing or drifted `expected_roster_revision` OR `expected_settings_revision` (including `mention_only` → `lead_auto` and `lead_bot_id` switch with unchanged membership) returns `ErrorCode::RevisionConflict` with zero message or dispatch committed; when the room update event is delayed, clients refresh via `get_room_roster` and display the updated `trigger_mode` and `lead_bot_id` from the same snapshot before resubmission. |
