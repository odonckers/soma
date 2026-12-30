---
id: ADR-0013
title: Pairing Mode and Multi-Human Agent Group Chat Over Synapse
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - docs/architecture/group-chat-pairing.md
  - docs/architecture/authorization.md
  - docs/protocol/synapse.md
  - docs/design/soma-clients.md
  - .ael/system.k
  - scripts/check_docs.py
---

# ADR-0013: Pairing Mode and Multi-Human Agent Group Chat Over Synapse

## Status

Accepted (2026-12-30).

## Context

Soma currently supports only global `SessionKind::Standing` bot sessions and 1:1 `SessionKind::ProjectChat` sessions (`crates/synapse/src/somad/mod.rs`). When `SomadNode::execute_chat_bot_turn` dispatches a turn, it populates `AuthContext.channel_viewers` with `[caller]` alone (`V = {caller}`), ignoring other subscribers on the thread. On a shared multi-human thread, that allows a higher-privilege human (for example, Parent `owen`) to prompt `bot:hearth` to prime private data (such as `vault:parents-finance`) and broadcast the answer onto a transcript readable by a lower-privilege human (such as Kid `leo`).

Four alternatives were considered and rejected:

1. **Reusing `SessionKind::Standing` with sender-only `V = {caller}`:** Causes a confused-deputy priming leak across shared transcripts whenever a higher-privilege human invokes a bot in front of lower-privilege participants.
2. **Computing `V` from currently connected sockets (`P_online`) instead of the full room roster (`M_humans(R)`):** Unsound because a temporarily disconnected room member (e.g. `leo`) reconnects later and replays `TurnCommitted` records from `EventStore.turns[thread_id]`, exposing content primed while they were offline.
3. **Client-side room/presence coordination or direct Desktop-to-remote-node sockets:** Violates zero client-only state ([ADR-0003](0003-synapse-open-wire-protocol.md)) and the Apple-first local-node invariant ([ADR-0007](0007-apple-first-local-node-and-tailscale-networking.md)), which requires Soma Desktop to attach strictly to its local `somad` while cross-host traffic flows Node-to-Node over Tailscale `PeerTls`.
4. **Persisting keystroke typing indicators in `events.wal.jsonl`:** `EventStore::append_with_span` executes `file.sync_all()` (`fsync`) on every durable `Sequence(u64)` event; persisting high-frequency typing heartbeats would thrash disk I/O and bloat cursor replay.

Furthermore, narrowing `ScopeAssertion` on the next `PrimeRequest` alone does not prevent context bleed when a lower-privilege human joins a room mid-session: external harness `--resume` bindings, pre-join transcript/LLM history, in-flight streaming `TurnDelta` frames, and `StandingHashCache` omissions can all leak prior restricted context unless explicitly isolated.

## Decision

We adopt **Pairing Mode / Multi-Human + Agent Group Chat** as a first-class `SessionKind::GroupRoom` owned by `somad` over the proposed Synapse v0.1+ negotiated capability `"group_chat_pairing"`, with `engramd` remaining stateless with respect to room membership.

Specifically:

1. **Full non-revoked roster intersection (`V(R) = M_humans(R) ∪ O_live(R)`):** Every `GroupRoom` maintains a WAL-backed human member roster `M_humans(R)` at monotonic `roster_revision: u64`. For every bot turn and gateway call in room `R`, `somad` populates `AuthContext.channel_viewers` with the full non-revoked human roster (plus any active read-only `Observer` subscribers), never just `{caller}` or `P_online`. An empty viewer set fails closed (`EffectiveTier = none`, `EffVaultPerms = ∅`).
2. **Three authenticated human entry paths honoring ADR-0007:**
   - *Local Host Operator (`LocalUnixOwner` on `Host_A`):* `Principal(Host_A, Human, owner_id)`.
   - *Direct Paired / OIDC Human Devices (`PairedTls` on `Host_A` for iOS `OOS-19`, tablets, remote `soma-tui`):* Extend `PairedDeviceRecord` with explicit `person_id: PersonId` (retaining `device_id` for per-device revocation) so every paired device carries its actual human identity rather than collapsing to `owner_uuid`.
   - *Workstation-to-Shared-Node Proxy (`Soma Desktop` / `Soma TUI` on `Host_B` → local `somad` → Tailscale `PeerTls` → `Host_A`):* Preserves `ADR-0007` while applying `PeerMaxTier <= act`, `inbound_grant.vault_ceiling` (default `{}`), `peer_tainted` on peer-contributed turns, and local-human-only `Approve` gates.
3. **Four-channel mid-session narrowing isolation:** When a new viewer joins such that `V_new ⊄ conf_audience`, `somad` MUST (a) invert `HarnessSessionBinding::can_resume` from `bound.is_subset(current)` to **`current_viewers.is_subset(&self.conf_audience)`** and isolate sandbox working directories by `(thread_id, bot_id, audience_hash(V_now))`; (b) default to `history_visibility = "from_join"`, filtering pre-join restricted turns from `GetThreadHistory`, snapshots, and LLM prompt assembly; (c) immediately cancel in-flight or queued turns whose `turn_conf_audience` does not cover `V_new` and suppress their auto-capture; and (d) key `StandingHashCache` by `(HostId, BotId, Option<String>, session_or_audience_key)` and send `standing_hash: None` whenever `resume_session_id.is_none()`.
4. **Dual-channel WAL vs. ephemeral presence:** Room mutations, roster transitions (`roster_revision`, `join_sequence` / `leave_sequence`), committed/cancelled turns, and approvals persist in `events.wal.jsonl` under `Sequence(u64)`. Viewing/typing/idle indicators travel as server-owned ephemeral `SomadServerFrame::RoomPresence` frames (zero `fsync`, TTL `<= 8s`, throttled client-side `>= 2s`).
5. **Deterministic turn-taking, narrow-by-default write-back, and roster-bound approvals:**
   - Default `trigger_mode = "mention_only"` for rooms with `>= 2` humans or `>= 2` bots; optional `"lead_auto"` for single-lead-bot active pairing (bypassed on `@human`-only asides or `human_only`).
   - `Queue` (default) keeps independent initiator delegators; `Steer` accumulates the union of steering humans so `⋂_{d in D}` narrows across all steerers; `Interrupt` is restricted to initiator, `RoomRole::Owner`, or `Approve` holder.
   - Post-turn auto-capture writes only `MemoryKind::Episode` to the executing bot's private `agent_mind` with server-bound `RecordAudience::Principals { ids: A_turn }` (refused if `peer_tainted` or secret-flagged).
   - Shared-room approvals enforce local human `Operator` authority (`LocalUnixOwner` / `PairedTls`, never `PeerTls` or `Bot`) bound to `(payload_sha256, bound_policy_generation, bound_roster_revision)`.
6. **Oracle-free per-caller scope disclosure:** Clients receive a caller-scoped `RoomScopeSummary` naming only which of the *caller's own* Vaults are excluded by the room intersection—never the names or count of another human's private Vaults.

## Consequences

### Positive

- **Closed confused-deputy & offline-replay leaks:** Shared-room turns cannot prime or commit private Vault content visible to any non-authorized room member, online or offline.
- **Zero hidden mid-session bleed:** Inverting `can_resume`, scoping sandboxes by audience hash, enforcing `from_join`, cancelling narrowed in-flight turns, and keying `StandingHashCache` per session/audience close all four context-carryover channels.
- **Zero client-only state & preserved local-node topology:** Desktop, TUI, and upcoming iOS remain thin Synapse consumers; `engramd` stays free of room/Circle tables; `ADR-0007` remains intact.
- **No WAL write amplification:** Ephemeral `RoomPresence` keeps live typing responsive without `fsync` overhead.

### Trade-offs & Negative

- **Session rotation cost on narrowing joins:** Adding a lower-privilege human forces a fresh external harness session and scratch directory, dropping cached LLM working context for safety.
- **Spec-first staging:** Wire RPCs, events, and `PairedDeviceRecord.person_id` are specified as proposed `"group_chat_pairing"` extensions in [group-chat-pairing.md](../architecture/group-chat-pairing.md) and must fail closed with `ErrorCode::UnsupportedCapability` until implemented across `crates/synapse`, `crates/somad`, `crates/engram`, `crates/soma-client`, `apps/desktop`, and `apps/tui`.
- **No retroactive declassification without approval:** Pre-join restricted turns remain hidden from newly joined members under `from_join` unless explicitly widened through human `ApprovalAttestation` (`gate = "widen_room_history"`).
