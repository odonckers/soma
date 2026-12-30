# Onboarding, Memory Ownership & Authorized Bot Discovery Specification

| Field | Value |
| --- | --- |
| **Spec ID** | `SOMA-SPEC-ONBOARDING` |
| **Version** | `1.0.0` |
| **Status** | Living Specification |
| **Governing ADRs** | [ADR-0003](../adr/0003-synapse-open-wire-protocol.md), [ADR-0005](../adr/0005-engram-dual-scope-documents-and-vaults.md), [ADR-0006](../adr/0006-circles-vaults-obo-federated-authorization.md), [ADR-0007](../adr/0007-apple-first-local-node-and-tailscale-networking.md), [ADR-0008](../adr/0008-cognitect-adrs-and-openid-living-specifications.md), [ADR-0009](../adr/0009-glass-box-xdg-and-zero-friction-ux.md), [ADR-0012](../adr/0012-profiles-spaces-and-bot-configurable-layout.md) |
| **Normative References** | RFC 2119, RFC 8174, RFC 9266, [`.ael/system.k`](../../.ael/system.k), [authorization.md](authorization.md), [synapse.md](../protocol/synapse.md), [profiles-spaces.md](profiles-spaces.md), [soma-clients.md](../design/soma-clients.md) |

This document specifies how a human joins a **personal**, **family**, or **organization** Soma stack, immediately receives transparent ownership and access over their authorized **Engram** Vaults and memory, and discovers a live **catalog of authorized bots, teams/squads, workspaces, and Spaces**—all strictly over **Synapse** (`synapse`) with zero client-only state or out-of-band endpoints.

> **Status:** Canonical architecture specification for `OOS-25`. Reconciles [authorization.md](authorization.md), [synapse.md](../protocol/synapse.md), [soma-clients.md](../design/soma-clients.md), and the Rust wire/daemon implementations in `crates/synapse`, `crates/somad`, and `crates/engram`. Aligns with `OOS-24` (`docs/architecture/profiles-spaces.md`, pending on `main`).
>
> **Scope note:** This document defines **proposed Synapse v0.1+ negotiated extensions** alongside existing wire contracts. Operations not yet implemented in `crates/synapse`, `crates/somad`, or `crates/engram` are explicitly marked as *proposed* and MUST fail closed when unnegotiated.

## Table of Contents

- [1. Design Goals & Architectural Invariants](#1-design-goals--architectural-invariants)
- [2. End-to-End Onboarding & Bootstrap Flow](#2-end-to-end-onboarding--bootstrap-flow)
  - [2.1 Five-Stage Trust Separation](#21-five-stage-trust-separation)
  - [2.2 Personal Workstation Startup (`mode = "personal"`)](#22-personal-workstation-startup-mode--personal)
  - [2.3 Family or Organization Invite Acceptance to First Usable Space](#23-family-or-organization-invite-acceptance-to-first-usable-space)
  - [2.4 Invite Activation, Idempotent Retries, Post-Revocation Receipt Recovery & Expiry Failure](#24-invite-activation-idempotent-retries-post-revocation-receipt-recovery--expiry-failure)
  - [2.5 Proposed Synapse Extension Capabilities & Fail-Closed Negotiation](#25-proposed-synapse-extension-capabilities--fail-closed-negotiation)
- [3. Authorized Bot, Team & Space Discovery Catalog](#3-authorized-bot-team--space-discovery-catalog)
  - [3.1 Mapping Existing Contracts to Proposed Catalog Extensions](#31-mapping-existing-contracts-to-proposed-catalog-extensions)
  - [3.2 Host-Qualified Identifiers & Proposed Catalog Schema](#32-host-qualified-identifiers--proposed-catalog-schema)
  - [3.3 Pre-Emission Visibility & Oracle-Free Filtering Rules](#33-pre-emission-visibility--oracle-free-filtering-rules)
  - [3.4 Wire Examples (Snapshot, Request/Response & Delta Event)](#34-wire-examples-snapshot-requestresponse--delta-event)
  - [3.5 Live Sync Edge Cases: Moves, Status, Duplicates, Gaps & Mid-Sync Reauth](#35-live-sync-edge-cases-moves-status-duplicates-gaps--mid-sync-reauth)
- [4. Memory & Vault Ownership Contract](#4-memory--vault-ownership-contract)
  - [4.1 Zero Path Wiring: Logical Addressing Across Three Vault Classes](#41-zero-path-wiring-logical-addressing-across-three-vault-classes)
  - [4.2 Proposed Vault Ownership Descriptor & Two-Hop Federated Mediation](#42-proposed-vault-ownership-descriptor--two-hop-federated-mediation)
  - [4.3 Browsing, Searching, Editing & Priming Semantics](#43-browsing-searching-editing--priming-semantics)
  - [4.4 Effective Rights, Read-Only Clamps, `peer_tainted` Rules & Human Promotion Gates](#44-effective-rights-read-only-clamps-peer_tainted-rules--human-promotion-gates)
  - [4.5 Ownership Grants No Implicit Admin Rights](#45-ownership-grants-no-implicit-admin-rights)
- [5. UX Integration (Profiles, Spaces, Desktop & TUI)](#5-ux-integration-profiles-spaces-desktop--tui)
  - [5.1 Alignment with `OOS-24` (Profiles & Spaces)](#51-alignment-with-oos-24-profiles--spaces)
  - [5.2 Soma Desktop (`apps/desktop`) & Soma TUI (`apps/tui`) Surface Mapping](#52-soma-desktop-appsdesktop--soma-tui-appstui-surface-mapping)
  - [5.3 Empty Access vs. Unavailable Service](#53-empty-access-vs-unavailable-service)
  - [5.4 Focus Recovery When a Selected Item Disappears](#54-focus-recovery-when-a-selected-item-disappears)
- [6. Revocation Fencing, Purge & Disconnected Freshness](#6-revocation-fencing-purge--disconnected-freshness)
  - [6.1 Client Revocation Fence & Purge State Machine](#61-client-revocation-fence--purge-state-machine)
  - [6.2 Durable Engram Acknowledgement (`authorization.md` §5.3)](#62-durable-engram-acknowledgement-authorizationmd-53)
  - [6.3 Disconnected Clients & Loss-of-Freshness Rules](#63-disconnected-clients--loss-of-freshness-rules)
- [7. Security & Threat Review](#7-security--threat-review)
- [8. Conformance & Future Runtime Verification Matrix](#8-conformance--future-runtime-verification-matrix)

## Requirements Notation

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"NOT RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as shown here.

---

## 1. Design Goals & Architectural Invariants

1. **Local Node Always (Client-Node Topology):** **Soma Desktop** (`apps/desktop`) and **Soma TUI** (`apps/tui`) **always** attach to their local **Soma Node** (`soma` / `somad`) via `LocalUnixOwner` (or `PairedTls` for remote devices such as future iOS clients). Desktop **never** opens a direct connection to an external family or company Soma Node; cross-host federation runs strictly Node-to-Node over Tailscale (`PeerTls`, mTLS 1.3, ALPN `synapse-peer/1`, bootstrapped via server-pinned `ALPN synapse-invite/1`).
2. **Synapse-First (Zero Client-Only State):** Onboarding state, invite acceptance receipts, peer enrollment summaries, authorized bot/team/workspace/Space catalogs, Vault ownership descriptors, search, editing, and priming live on `somad` and `engramd` and are 100% driven over **Synapse** (`soma-client` → local `somad` → `PeerTls` / `engram-client` → target `somad` / `engramd`).
3. **Single-Owner Authority Split:** Preserves [authorization.md](authorization.md) §1.1 and `.ael/system.k` boundaries:
   - Each `somad` exclusively owns its `[principals]`, `[circles]`, `[bots]`, `[peers]`, live viewers, `policy_generation`, Space/folder placement hints, catalog projection, and Ed25519 `ScopeAssertion` minting for its own backing `engramd`.
   - Each `engramd` exclusively owns its `[vaults]`, Markdown docs, memories, search indexes, `min_policy_generation` floors, `[trust.issuers]` verification, and 4-stage pre-scoring admission filtering.
   - Clients depend only on `soma-client` and `synapse`, never on `engram-client`, `somad`, or `engram` internals (`decision.client_sdk_boundary`, `decision.somad_engram_isolation`).
4. **Deny-by-Default & Fail-Closed:**
   - New peer enrollments start with **zero grants** (`grant_revision = 1`).
   - Unsupported or unnegotiated Synapse extensions fail closed (`ErrorCode::UnsupportedCapability` or `ErrorCode::Forbidden`).
   - Missing, unauthorized, and cross-workspace IDs return indistinguishable `ErrorCode::NotFound`.
5. **Pre-Emission Filtering:** Every catalog listing, workspace summary, squad membership list, Space placement hint, count, search hit, priming `<memories>` block, and delta event is filtered by the caller's effective OBO scope **before** leaving the server.

---

## 2. End-to-End Onboarding & Bootstrap Flow

### 2.1 Five-Stage Trust Separation

Soma separates five distinct security concerns that MUST NOT be conflated or collapsed into a single "connected" boolean:

| Stage | Concern | Mechanism / Authoritative Source | Failure / Unready Behavior |
| --- | --- | --- | --- |
| **1. Reachability** | Tailscale mesh transport | `tailscale status --json`, `is_tailscale_ip` (`100.64.0.0/10` or `fd7a:115c:a1e0::/48`), `validate_remote_bind_addr` (rejects `0.0.0.0`/`::` and LAN/WAN), raw Layer-4 `tailscale serve --tcp` (`crates/somad/src/transport/tailscale.rs`). | Peer marked `offline` / `unreachable`. Zero cached private data displayed beyond freshness lease (§6.3). |
| **2. Pinned Peer Enrollment** | Node-to-Node cryptographic identity | Out-of-band `soma peer enroll` **or** two-step invite bootstrap (§2.3): **Stage 2a** (`ALPN synapse-invite/1`, server-pinned TLS 1.3 + RFC 9266 `EXPORTER-Channel-Binding` Ed25519 & `spt_` HMAC proof) registers the invitee's `(HostId, DaemonName, tls_spki_sha256, ed25519_pubkey_sha256)` in `PeerRegistry` and hot-reloads `PinnedSpkiClientVerifier`; **Stage 2b** upgrades to steady-state `PeerTls` mTLS 1.3 (`ALPN synapse-peer/1`, `0-RTT` disabled) ([authorization.md](authorization.md) §5.1). | **Starts at `grant_revision = 1` with zero grants (`inbound_grants = []`, `outbound_grants = []`).** Enrollment alone proves *which* host is speaking, not *what* it may access. |
| **3. Member Identity** | Human or bot principal | Canonical `Principal = (issuer: HostId, kind: PrincipalKind, id: Uuid)` authenticated via `LocalUnixOwner` (kernel `euid`), `PairedTls` (`sdt_<64-hex>` digest bound to `PersonId`), or enterprise OIDC `(oidc_issuer, oidc_sub)` mapped to `PersonId`. | Unauthenticated or ambiguous identity fails closed (`ErrorCode::Unauthenticated` / `NotFound`). |
| **4. Circle Resolution** | Group membership on host | Host-local `[circles]` DAG (cycle-free, depth `<= 8`). **Zero remote Circle injection:** remote principals are admitted only when explicitly listed as locally pinned `(HostId, PrincipalKind, Uuid)` members ([authorization.md](authorization.md) §1.3). | Cycles, unresolved refs, or missing pin reject policy load/hot-reload and fail closed. |
| **5. Bilateral Grants** | Action & Vault ceilings | Both sender `outbound_grants` AND receiver `inbound_grants` must match exact pinned `(HostId, PrincipalKind, Uuid)` entries, action name, `max_tier <= act`, `1 <= hops <= max_hops`, `now < expires_at`, and `vault_ceiling` (defaults to `{}`). | Missing grant on either side denies immediately; `vault_ceiling = {}` yields valid **empty access** (§5.3), not a transport error. |

```mermaid
flowchart LR
  subgraph L["Local Machine"]
    UI["Soma Desktop / TUI"]
    LN["Local Soma Node\n(somad, owner euid)"]
    LE["Local Engram\n(embedded or Unix)"]
    UI -->|"LocalUnixOwner\n(Synapse v0.1+)"| LN
    LN -->|"engram-client\n+ ScopeAssertion(issuer=LN)"| LE
  end

  subgraph TS["Tailscale Mesh (L4 TCP Passthrough)"]
    M["100.64.0.0/10 / ULA\n(no wildcard binds)"]
  end

  subgraph R["Family / Org Host"]
    RN["Remote Soma Node\n(somad, home-nas / core-acme)"]
    RE["Remote Engram\n(engramd, Vaults)"]
    RN -->|"engram-client\n+ ScopeAssertion(issuer=RN)"| RE
  end

  LN <-->|"1. Tailscale -> 2a. synapse-invite/1\n-> 2b. synapse-peer/1 -> 3-5. Identity/Circles/Grants"| M
  M <--> RN
```

### 2.2 Personal Workstation Startup (`mode = "personal"`)

On a personal machine, the user runs zero manual configuration or path wiring:

1. **Attach or Start Local Node:** Soma Desktop MUST target `$XDG_RUNTIME_DIR/soma/somad.sock` (`0600` socket; when `XDG_RUNTIME_DIR` is unset on macOS, fallback runtime directory `~/.local/state/soma/run` is `0700` and socket is `0600`; never `~/Library/Application Support/Soma`). *Implementation gap:* current `apps/desktop/src/main.rs:21,71` and `apps/desktop/src/node.rs:229–242,256–260` still default to `~/.soma/run` when no override is set and ignore `XDG_RUNTIME_DIR` (pending `ADR-0009` alignment). If a compatible node responds, Desktop attaches (`ExternalService`, never stopped on quit); on confirmed absence under `SpawnLock` (`desktop-spawn.lock` in the same runtime dir), it spawns bundled `soma up` (`DesktopManaged`), which supervises embedded `engramd` (`apps/desktop/src/node.rs`).
2. **Deterministic Policy Compilation & Glass-Box XDG Sync:** `somad` loads `$XDG_STATE_HOME/soma/owner.json` (default `~/.local/state/soma/owner.json`, `0600`, stable UUIDv7 `owner_id` bound to OS `euid`) and syncs open-format TOML/Markdown/JSONL under `~/.config/soma`, `~/.local/share/soma`, `~/.local/state/soma`, and disposable `~/.cache/soma` (`ADR-0009`). It compiles `mode = "personal"` into the exact same policy AST used by `standard` and `organization` ([authorization.md](authorization.md) §2.3):
   - `circle:owner = { members = ["human:owner"] }`
   - `grants.bot`: `circle:owner` → all non-`internal` local bots at `tier = "approve"`
   - `grants.vault`: `circle:owner` → all local vaults at `{read, prime, write, admin}` (still clamped by `read_only = true` in `engramd`)
3. **Synapse Handshake & Capability Negotiation:** Client sends `ClientHello` requesting core capabilities plus optional discovery/onboarding extensions (§2.5). `ServerHello` returns `log_id`, `high_water`, `role: "operator"`, `visibility`, and the deterministic intersection of capabilities.
4. **Initial Sync:** Client subscribes to `Directory` (or proposed `Catalog`), `Workspace`, `Inbox`, and `Approvals`. `somad` emits authoritative snapshots (`SnapshotEnvelope`). Vaults (`owner-mind`, mounted directories like `~/Notes`, and active `workspace_docs`) appear immediately under **Docs / Vaults** without manual path entry.

### 2.3 Family or Organization Invite Acceptance to First Usable Space

> [!NOTE]
> **Why invite bootstrap requires two-step ALPN (`synapse-invite/1` → `synapse-peer/1`):** In `crates/somad/src/transport/peer_tls.rs`, `PinnedSpkiClientVerifier::verify_client_cert` rejects any `ALPN synapse-peer/1` TLS 1.3 handshake during the cryptographic handshake unless the client's leaf SPKI SHA-256 is *already* in the host's `PeerRegistry::pinned_spkis()`, and `revoke_enrollment` removes the deleted enrollment's SPKI from `peers.json`. An out-of-band invite created before the host knows the invitee's `tls_spki_sha256` (and any post-revocation reconnect checking a receipt) therefore cannot traverse `synapse-peer/1` directly.
>
> **Stage 2a (`ALPN synapse-invite/1`)** solves both cleanly on the host's peer listener without weakening `synapse-peer/1`: the invitee pins the host's `tls_spki_sha256` from the signed invite, while the host's `synapse-invite/1` handler gates pre-auth connections behind `MAX_PRE_AUTH_CONNECTIONS` (`64`) and per-`SourceBucket` failure lockouts (`crates/somad/src/transport/paired_tls.rs`), verifies the invitee's Ed25519 signature + `one_time_secret` HMAC over RFC 9266 `EXPORTER-Channel-Binding`, and *only then* either registers the empty `grant_revision = 1` SPKI pin (allowing **Stage 2b** upgrade to mutual-SPKI `ALPN synapse-peer/1`) or serves a read-only `GetInviteReceipt` lookup.

When a member (e.g. **Maya** joining `home-nas` or **Dana** joining `core-acme`) receives an out-of-band invite:

```mermaid
sequenceDiagram
  autonumber
  actor U as Invitee (Maya)
  participant UI as Soma Desktop / TUI
  participant LN as Local somad (maya-mac)
  participant RN as Host somad (home-nas)
  participant RE as Host engramd (home-nas-engram)

  U->>UI: Paste invite token / link
  UI->>LN: Request::AcceptInvite { command_id, invite_token, target_profile_id }
  LN->>LN: Parse invite (host_id, tailscale_endpoint, tls_spki_sha256, ed25519_pubkey_sha256, invite_id, expires_at)
  LN->>RN: Stage 1: Tailscale TCP connect (validate 100.64.0.0/10 or ULA)
  LN->>RN: Stage 2a: TLS 1.3 ALPN synapse-invite/1 (pin RN SPKI) + RFC 9266 Ed25519 & spt_ HMAC proof
  RN-->>LN: Empty PeerEnrollmentRecord persisted (enrollment_id, grant_revision = 1, grants = []) + SPKI verifier reloaded
  LN->>RN: Stage 2b: Mutual-SPKI PeerTls mTLS 1.3 + ALPN synapse-peer/1 + PeerAuthProof
  LN->>RN: Stage 3: RedeemInvite { command_id, invite_id, invite_secret_proof, invitee_principal }
  RN->>RN: 1. Lookup receipt UUIDv5(sender_host_id, command_id) first\n2. If none, verify now < expires_at & unconsumed
  RN->>RN: Stage 4: Bind pinned principal into pre-approved Circle(s) & increment policy_generation
  RN->>RN: Stage 5: Activate bilateral inbound_grants (grant_revision = 2, vault_ceiling explicit)
  RN->>RE: IssuerHeartbeat / policy_generation sync
  RE-->>RN: Epoch floor acknowledged
  RN-->>LN: InviteAccepted { enrollment_id, receipt_status: "committed", receipt_grant_revision: 2, current_grant_revision: 2, current_policy_generation, status: "active", current_authorized_grants, spaces_hint }
  LN->>LN: Intersect current_authorized_grants with invite ceiling, persist outbound_grants (fsync) & merge RN policy_generation
  LN-->>UI: Response::InviteAccepted { peer_host_id, enrollment_id, status: "active", current_grant_revision, current_authorized_grants }
  UI->>LN: Subscribe(Catalog { profile_id, workspaces_by_host })
  LN->>RN: CatalogSync (negotiated federated_catalog over synapse-peer/1)
  RN-->>LN: Filtered CatalogSnapshot (hosts, workspaces, bots, squads, Spaces, Vault descriptors)
  LN-->>UI: Render first usable Space (bots + Vaults ready)
```

Note the invariant: **Even during invite acceptance, enrollment starts empty (`grant_revision = 1`, zero grants).** Only the atomic, server-verified `RedeemInvite` step over mutual-SPKI `synapse-peer/1` transitions the enrollment to `grant_revision = 2` with the host operator's pre-approved Circle bindings and bilateral grants.

### 2.4 Invite Activation, Idempotent Retries, Post-Revocation Receipt Recovery & Expiry Failure

An **invite** is a host-issued, signed, single-use onboarding offer created by an authenticated local `human` operator (`TransportTrust::LocalUnixOwner` + `ConnectionRole::Operator`, or an enterprise OIDC-verified admin mapped to `circle:owner` / `circle:team-*`):

| Field | Purpose |
| --- | --- |
| `invite_id` (UUIDv7) | Unique invite identifier. |
| `issuer_host_id` / `daemon_name` | Target host issuing the invite. |
| `endpoint` | Tailscale CGNAT/ULA/MagicDNS address and port. |
| `tls_spki_sha256` / `ed25519_pubkey_sha256` | Pinned host TLS & Ed25519 fingerprints. |
| `one_time_secret` (`spt_<64-hex>`) | Stored server-side only as SHA-256 digest; bound into RFC 9266 channel-binding HMAC proof. |
| `preapproved_circles` | Explicit Circle slugs on the host operator's invite (e.g. `["circle:parents"]`). |
| `preapproved_bot_grants` / `preapproved_vault_ceiling` | Explicit ceiling of bots (optional `[]` for Vault-only shares), `allowed_actions`, `max_tier <= act`, `max_hops`, and Vault permissions (empty map `{}` allowed). |
| `default_space_hint` | Optional host-owned Space to focus after bootstrap. |
| `expires_at` (UTC) | Exclusive deadline (`now < expires_at`); mandatory in `mode = "organization"`. |
| `operator_approval_id` | Binds the invite to the human operator sign-off that created it. |

**Activation rule:**
- On `RedeemInvite`, the host executes under its store writer lock in **strict order**:
  1. **Dedup receipt lookup first:** look up `UUIDv5(sender_host_id, sender_command_id)`. If found, verify request parameter equality (mismatch → `ErrorCode::CommandIdTaken`) and return the stored outcome reflecting **live** enrollment status without re-running first-use expiry checks (see *Idempotent retry & receipt-only recovery rule* below).
  2. **First-use validation:** only when no committed receipt exists, verify `now < expires_at`, invite is unconsumed, `invite_secret_proof` matches, and the invitee's pinned `(HostId, PrincipalKind, Uuid)` matches any optional `bound_invitee` restriction.
- If first-use validation passes, the host adds the pinned invitee to the pre-approved Circle(s), records the bilateral `inbound_grants` row (at `grant_revision = 2`, never `approve` tier), increments `policy_generation`, persists via `fsync`, and commits an atomic dedup receipt keyed by `UUIDv5(sender_host_id, sender_command_id)` recording `{ invite_id, sender_host_id, sender_ed25519_pubkey_sha256, enrollment_id, receipt_grant_revision: 2, committed_at }`.
- **`InviteAccepted` separates historical receipt from live grant state:**
  - Historical receipt fields: `{ receipt_status: "committed", receipt_grant_revision, committed_at }` (immutable proof of the original `RedeemInvite` commit).
  - Current live enrollment fields: `{ current_grant_revision, current_policy_generation, status: "active" | "revoked", current_authorized_grants }`, where `current_authorized_grants` carries `{ target_bots, allowed_actions, max_tier, max_hops, vault_ceiling, expires_at }`.
  - Before persisting its `outbound_grants` row and reporting `status: "active"`, the local `somad` reconciles against **`current_authorized_grants`** (intersected with the invite's original pre-approved ceiling) — never obsolete terms from `receipt_grant_revision` if an operator narrowed the enrollment at a higher revision (e.g. removing `vault_search` at revision 3). Matching `outbound_grants` never widen local `owner` privileges.

**Idempotent retry & receipt-only recovery rule:**
- After a lost reply (even across a disconnect, consumption, expiry, or revocation), the **original caller** can recover its receipt on a fresh connection:
  - If the enrollment's SPKI pin is still active in `PeerRegistry`, `LN` may query over `ALPN synapse-peer/1` (`GetInviteReceipt { command_id, invite_id }` or same-`CommandId` `RedeemInvite`).
  - If the reply was lost **and** the enrollment was subsequently revoked (`revoke_enrollment` deleted `LN`'s SPKI pin from `peers.json`), `LN` connects over **`ALPN synapse-invite/1`** presenting its Ed25519 signature over RFC 9266 `EXPORTER-Channel-Binding` matching the receipt's pinned `(sender_host_id, sender_ed25519_pubkey_sha256)` and calls `GetInviteReceipt { command_id, invite_id }`. `synapse-invite/1` receipt-only recovery **never** re-pins `LN`'s SPKI in `PeerRegistry`, **never** mints grants, and **never** reactivates a revoked enrollment.
- Client `CommandId` MUST be UUIDv4 or UUIDv7; UUIDv5 is rejected with `ErrorCode::ReservedCommandId`.
- Step 1 matches `UUIDv5(sender_host_id, sender_command_id)` and parameter equality:
  - If the enrollment is still **live**, return `receipt_status: "committed"` alongside the **current live** `current_grant_revision`, `current_policy_generation`, and `current_authorized_grants` (so an edit at revision 3 supersedes revision 2 instead of restoring removed actions) with zero duplicate enrollment, Circle entry, or double-incremented `grant_revision`.
  - If the enrollment was **subsequently revoked**, return `receipt_status: "committed"`, `status: "revoked"`, and `current_authorized_grants: []` — **never reactivate** a revoked enrollment.
- Reusing the same `CommandId` with different parameters returns `ErrorCode::CommandIdTaken`.
- If the network drops after `RedeemInvite` commits on the host and the client retries with a *new* `CommandId`, the consumed invite rejects `RedeemInvite` without minting a second enrollment; the client reconciles via `GetInviteReceipt`.

**Expiry & rejection rule (uncommitted first-use only):**
- Only when **no dedup receipt exists**, if `now >= expires_at`, the host rejects Stage 2a / `RedeemInvite` with `ErrorCode::ApprovalExpired` (or `ErrorCode::InvalidPairingCode` on bad HMAC proof), persists **zero** Circle memberships, **zero** grants, and removes any uncommitted empty Stage 2a enrollment.
- Clients display an explicit **Invite expired — request a new invite from your admin** state and clear the rejected token from memory.

### 2.5 Proposed Synapse Extension Capabilities & Fail-Closed Negotiation

> [!IMPORTANT]
> **Gap in existing `authorization.md` §5.2 & `crates/somad/src/config.rs`:** Current `PeerAction` (`crates/somad/src/config.rs:95-100`) only enumerates `["message", "hand_off", "escalate", "accept_result"]` and requires non-empty `target_bots`. There is **no** existing catalog discovery action, **no** federated Vault query action, and **no** invite-onboarding capability in `crates/synapse/src/handshake.rs` yet.

This specification introduces **four proposed negotiated capabilities** (parsed safely today via `Capability::Other(String)` in `crates/synapse/src/handshake.rs`) and **corresponding `PeerAction` / bilateral grant extensions**:

| Proposed `Capability` Wire String | Peer Grant `allowed_actions` Entry | Service | Purpose |
| --- | --- | --- | --- |
| `"invite_onboarding"` | *(Stage 2a `ALPN synapse-invite/1` for unconsumed `invite_id` + `operator_approval_id`, **or** read-only `GetInviteReceipt` for the original caller's Ed25519 identity even after consumption, expiry, or revocation)* | `somad` | `AcceptInvite`, `BootstrapInviteEnrollment`, `RedeemInvite`, `GetInviteReceipt`, `CreateInvite` (local operator only), `RevokeInvite`. |
| `"federated_catalog"` | `"catalog_read"` | `somad` | `GetCatalog`, `ResolveCatalogEntry`, `Catalog` subscription (`hops = 1` node-to-node hop; permits `target_bots = []` when no bot dispatch is granted). |
| `"vault_ownership_query"` | `"vault_list"`, `"vault_read"`, `"vault_search"`, `"vault_write"`, `"vault_prime"` | `somad` ↔ `engramd` | Federated Vault descriptors, effective permissions, browse/search/edit/prime mediated two-hop (`LN` → `PeerTls` → `RN` → `engram-client` → `RE`; permits `target_bots = []` for Vault-only shares). |
| `"policy_epoch_fence"` | *(mandatory whenever `"federated_catalog"` or `"vault_ownership_query"` is negotiated)* | `somad` ↔ `engramd` | Attaches per-host `policy_generation` maps (`hosts[]` / `evaluated_epochs`) to catalog snapshots, events, and one-shot RPC responses. |

**Fail-closed rule:**
- If a capability is **not** present in `ServerHello.capabilities` (or if `"federated_catalog"` / `"vault_ownership_query"` is requested without `"policy_epoch_fence"`), the client MUST treat it as unsupported and MUST NOT issue those methods.
- If a server receives an unnegotiated method, it returns `ErrorCode::UnsupportedCapability`.
- If a peer calls `catalog_read` or any `vault_*` operation without that exact action string in **both** sender `outbound_grants.allowed_actions` and receiver `inbound_grants.allowed_actions`, the operation fails closed with `ErrorCode::Forbidden` (or `ErrorCode::NotFound` for resource-level Vault probes to avoid existence oracles).

---

## 3. Authorized Bot, Team & Space Discovery Catalog

### 3.1 Mapping Existing Contracts to Proposed Catalog Extensions

Rather than replacing existing Synapse primitives, the **Authorized Catalog** layers cleanly onto `crates/synapse/src/somad/mod.rs` and `crates/synapse/src/engram/mod.rs`:

| Domain Need | Existing Synapse Contract (on `main`) | Limitation Today | Proposed Extension (`federated_catalog` / `vault_ownership_query`) |
| --- | --- | --- | --- |
| List visible bots | `SomadRequest::ListBots` → `SomadResponse::Bots { bots: Vec<BotDescriptor> }` | No squad membership, no lead flag, no Space placement, no effective tier/actions, no `policy_generation`. | `GetCatalog { profile_id, workspaces_by_host, include_offline }` → `Catalog { catalog_revision, evaluated_epochs, hosts, workspaces, bots, squads, spaces, vaults }` (`ListBots` kept as flat compatibility subset). |
| Exact resolve | `SomadRequest::ResolveBot { query }` → `SomadResponse::Bot { bot }` | Works for `public` and exact-match `private`, denies `internal`. Lacks `effective_tier` / `effective_actions` / `evaluated_epochs`. | `ResolveCatalogEntry { query, profile_id }` → `CatalogBotEntry` (exact same `public`/`private`/`internal` rules and `NotFound` oracle resistance). |
| Live directory stream | `SomadSubscriptionTarget::Directory` → `SomadSnapshot::Directory { hosts, bots }`, `SomadEvent::HostUpdated` / `BotUpdated` / `SquadUpdated` | Separate from `Automation` (`Squads`) and `Workspace` (`Projects`). No atomic team-move removal or per-host `policy_generation` vector. | `SomadSubscriptionTarget::Catalog { profile_id, workspaces_by_host }` → `SomadSnapshot::Catalog` + `SomadEvent::CatalogUpdated` / `CatalogEntryRemoved` / `TeamMoved` carrying `(host_id, policy_generation)` and `previous -> sequence`. `workspaces_by_host` (`BTreeMap<HostId, WorkspaceId>`) is bound into `CursorBinding` and cache keys so multi-host Spaces and multiple open workspaces under one Profile never collide or hide remote `workspace_docs` vaults. |
| Vault & doc discovery | `SomadRequest::EngramDocGateway(EngramDocGatewayRequest::{ListMounts, GetDoc, ListDocs, SearchDocs})` → `GatewayMounts { mount_ids }` / `GatewayDocs { docs }` | `ListMounts` returns bare `Vec<MountId>` (no display name, `read_only`, `host_id`, `vault_kind`, or effective perms). `GatewayDocs` lacks `evaluated_epochs` and `vault_id`. | `ListVaults { profile_id, workspaces_by_host }` → `Vaults { evaluated_epochs, vaults: Vec<VaultOwnershipDescriptor> }` + extended `GatewayDocs { evaluated_epochs, docs }` carrying `vault_id`, `host_id`, `read_only`, and `effective_perms`. |

### 3.2 Host-Qualified Identifiers & Proposed Catalog Schema

Every entry crossing a host boundary MUST be **host-qualified** so identical slugs on two federated nodes (e.g., `chief@macbook` vs `chief@home-nas`) never collide:

```text
HostQualifiedId = (host_id: HostId, resource_id: Uuid)
QualifiedAddress = "<slug>@<daemon_name>"   // 1..=64 chars [a-z0-9-] each
```

#### Proposed `CatalogHostEntry` & `CatalogWorkspaceEntry`

Every enrolled or contributing host in the active Profile MUST appear in `hosts[]` — **even when that host contributes zero visible bots, squads, or Vaults** — so per-host epoch fencing and per-host Engram health remain unambiguous:

| Struct | Fields | Purpose |
| --- | --- | --- |
| `CatalogHostEntry` | `host_id: HostId`, `daemon_name: DaemonName`, `availability: "online" \| "recently_lost" \| "offline" \| "unknown"`, `engram_status: "online" \| "unavailable" \| "disabled"`, `policy_generation: u64` | Authoritative per-host epoch and independent per-host `engramd` health (so one peer's `engram_unavailable` never marks local or other peers' Vaults offline). |
| `CatalogWorkspaceEntry` | `host_id: HostId`, `workspace_id: WorkspaceId`, `slug: String`, `display_name: String`, `revision: u64` | Host-owned workspaces passing `CompiledPolicy::can_view_workspace` (`crates/somad/src/authz.rs:983-996`), enabling discovery of `workspace_docs` Vaults on newly joined hosts before the client knows remote `WorkspaceId`s. |

#### Proposed `CatalogBotEntry`

| Field | Type | Description |
| --- | --- | --- |
| `host_id` | `HostId` | Authoritative hosting Soma Node. |
| `bot_id` | `BotId` | Explicit UUIDv4/v7 (never derived from filenames). |
| `address` | `QualifiedAddress` | Canonical `<slug>@<daemon_name>`. |
| `display_name` | `String` | Human-readable label. |
| `visibility` | `ContactVisibility` | `public` (in listings) or `private` (exact `Resolve*` only). `internal` **never** appears. |
| `squad_ids` | `Vec<HostQualifiedId>` | Authorized squads/teams containing this bot (filtered pre-emission). |
| `space_placements` | `Vec<SpacePlacementHint>` | Server-owned `{ profile_id, space_id, placement: "team_folder" \| "standalone" }`. |
| `availability` | `enum` | Heartbeat health: `"online" \| "recently_lost" \| "offline" \| "unknown"`. |
| `workload` | `enum` | Active run state: `"working" \| "queued" \| "idle"`. |
| `effective_tier` | `enum` | Caller's computed `EffectiveTier`: `"observe" \| "chat" \| "act" \| "approve"` (`<= "act"` across `PeerTls`). Items evaluating to `"none"` are omitted. |
| `effective_actions` | `BTreeSet<String>` | Allowed operations for this caller (e.g., `["message", "hand_off"]`). |
| `ask_before` | `BTreeSet<String>` | Actions requiring human sign-off (UI preview hint; server enforces authoritatively). |
| `capabilities` | `BTreeSet<Capability>` | Declared harness/bot capabilities. |
| `policy_generation` | `u64` | Authoritative epoch of `host_id` at which this row was evaluated. |

#### Proposed `CatalogSquadEntry`

| Field | Type | Description |
| --- | --- | --- |
| `host_id` | `HostId` | Hosting Soma Node. |
| `squad_id` | `SquadId` | Unique squad UUID. |
| `name` | `String` | Team/squad display name. |
| `mode` | `SquadMode` | `leader` or `direct`. |
| `visible_lead_bot_id` | `Option<HostQualifiedId>` | Set **only** when the lead bot is visible to this caller (`public` and `EffectiveTier >= observe`). **`None` when hidden — clients render NO placeholder.** |
| `visible_member_bot_ids` | `Vec<HostQualifiedId>` | Filtered list of member bots authorized for this caller. Empty squads with zero visible members are omitted entirely. |
| `space_placements` | `Vec<SpacePlacementHint>` | Server-owned placement under the Profile's Spaces. |
| `policy_generation` | `u64` | Evaluation epoch on `host_id`. |

#### Proposed `CatalogSpaceEntry`

| Field | Type | Description |
| --- | --- | --- |
| `profile_id` | `Uuid` | Owning Profile identifier (aligning with `OOS-24`). |
| `space_id` | `Uuid` | Server-owned Space identifier. |
| `name` | `String` | Space label (e.g. `Personal`, `Family`, `Acme Payments`). |
| `source_host_ids` | `Vec<HostId>` | Local and/or enrolled peer nodes contributing to this Space. |
| `visible_counts` | `CatalogCounts` | `{ bots, squads, vaults }` computed **strictly after** visibility filtering. |

### 3.3 Pre-Emission Visibility & Oracle-Free Filtering Rules

1. **Filter before emitting anything:** Rows, `visible_counts`, `visible_member_bot_ids`, `visible_lead_bot_id`, `workspaces`, and delta events are computed *after* evaluating the caller's `EffectiveTier` and `EffVaultPerms`. Zero-row squads and unauthorized Spaces are dropped before serialization.
2. **Contact visibility rules** (preserving [authorization.md](authorization.md) §1.2 and `crates/synapse/src/visibility.rs`):
   - `public`: listed in `GetCatalog` / `Catalog` snapshot and resolvable by exact match when `EffectiveTier >= observe`.
   - `private`: **omitted** from all listings, counts, and squad member lists; resolvable **only** by exact match via `ResolveBot` / `ResolveCatalogEntry`. Unauthorized and non-existent queries return identical `ErrorCode::NotFound`.
   - `internal`: **omitted from both listings and exact resolves**, even for `ConnectionRole::Operator` on `LocalUnixOwner`. Reachable solely by literal `internal_senders` UUIDs (`INV-AUTH-08`).
3. **Hidden team lead:** If a squad's configured `leader_bot_id` is `internal`, `private`, or unauthorized (`EffectiveTier == none`), `visible_lead_bot_id` MUST be `null` (`None`). Neither the wire frame nor Desktop/TUI may emit a placeholder row (`"Hidden lead"`, `"1 restricted member"`, or empty pinned slot).
4. **No existence leak on delta events:** When a bot or squad becomes unauthorized for subscriber `S`, `somad` emits `CatalogEntryRemoved` **only** if that entry was previously visible in `S`'s active snapshot/stream, or triggers `ResyncFrame { reason: VisibilityRevoked }` to force a clean resnapshot.

### 3.4 Wire Examples (Snapshot, Request/Response & Delta Event)

*Proposed `json` wire examples (not yet in `crates/synapse/schema/`):*

```json
{
  "frame": "request",
  "id": 41,
  "body": {
    "method": "get_catalog",
    "profile_id": "019412b0-0000-7000-8000-000000000300",
    "workspaces_by_host": {
      "019412b0-0000-7000-8000-000000000001": "019412b0-0000-7000-8000-000000000200"
    },
    "include_offline": true
  }
}
```

```json
{
  "frame": "snapshot",
  "subscription_id": 7,
  "at_sequence": 128,
  "body": {
    "kind": "catalog",
    "hosts": [
      {
        "host_id": "019412b0-0000-7000-8000-000000000001",
        "daemon_name": "home-nas",
        "availability": "online",
        "engram_status": "online",
        "policy_generation": 14
      }
    ],
    "workspaces": [
      {
        "host_id": "019412b0-0000-7000-8000-000000000001",
        "workspace_id": "019412b0-0000-7000-8000-000000000200",
        "slug": "household",
        "display_name": "Household",
        "revision": 3
      }
    ],
    "spaces": [
      {
        "profile_id": "019412b0-0000-7000-8000-000000000300",
        "space_id": "019412b0-0000-7000-8000-000000000400",
        "name": "Family",
        "source_host_ids": ["019412b0-0000-7000-8000-000000000001"],
        "visible_counts": { "bots": 2, "squads": 1, "vaults": 2 }
      }
    ],
    "squads": [
      {
        "host_id": "019412b0-0000-7000-8000-000000000001",
        "squad_id": "019412b0-0000-7000-8000-000000000500",
        "name": "Household",
        "mode": "leader",
        "visible_lead_bot_id": {
          "host_id": "019412b0-0000-7000-8000-000000000001",
          "resource_id": "019412b0-0000-7000-8000-000000000020"
        },
        "visible_member_bot_ids": [
          {
            "host_id": "019412b0-0000-7000-8000-000000000001",
            "resource_id": "019412b0-0000-7000-8000-000000000020"
          },
          {
            "host_id": "019412b0-0000-7000-8000-000000000001",
            "resource_id": "019412b0-0000-7000-8000-000000000021"
          }
        ],
        "space_placements": [
          {
            "profile_id": "019412b0-0000-7000-8000-000000000300",
            "space_id": "019412b0-0000-7000-8000-000000000400",
            "placement": "team_folder"
          }
        ],
        "policy_generation": 14
      }
    ],
    "bots": [
      {
        "host_id": "019412b0-0000-7000-8000-000000000001",
        "bot_id": "019412b0-0000-7000-8000-000000000020",
        "address": "hearth@home-nas",
        "display_name": "Hearth",
        "visibility": "public",
        "squad_ids": [
          {
            "host_id": "019412b0-0000-7000-8000-000000000001",
            "resource_id": "019412b0-0000-7000-8000-000000000500"
          }
        ],
        "space_placements": [
          {
            "profile_id": "019412b0-0000-7000-8000-000000000300",
            "space_id": "019412b0-0000-7000-8000-000000000400",
            "placement": "team_folder"
          }
        ],
        "availability": "online",
        "workload": "idle",
        "effective_tier": "chat",
        "effective_actions": ["message"],
        "ask_before": ["promote_memory", "calendar_external_invite"],
        "capabilities": ["somad_core"],
        "policy_generation": 14
      },
      {
        "host_id": "019412b0-0000-7000-8000-000000000001",
        "bot_id": "019412b0-0000-7000-8000-000000000021",
        "address": "tutor@home-nas",
        "display_name": "Tutor",
        "visibility": "public",
        "squad_ids": [
          {
            "host_id": "019412b0-0000-7000-8000-000000000001",
            "resource_id": "019412b0-0000-7000-8000-000000000500"
          }
        ],
        "space_placements": [
          {
            "profile_id": "019412b0-0000-7000-8000-000000000300",
            "space_id": "019412b0-0000-7000-8000-000000000400",
            "placement": "team_folder"
          }
        ],
        "availability": "online",
        "workload": "idle",
        "effective_tier": "act",
        "effective_actions": ["message", "hand_off"],
        "ask_before": ["promote_memory"],
        "capabilities": ["somad_core"],
        "policy_generation": 14
      }
    ],
    "vaults": [
      {
        "host_id": "019412b0-0000-7000-8000-000000000001",
        "engram_server_id": "019412b0-0000-7000-8000-000000000002",
        "vault_id": "019412b0-0000-7000-8000-000000000100",
        "slug": "recipes",
        "display_name": "Family Recipes",
        "vault_kind": "mounted_dir",
        "workspace_id": null,
        "read_only": true,
        "indexed": true,
        "effective_perms": ["read", "prime"],
        "max_classification": "internal",
        "write_policy": "auto_within_audience",
        "policy_generation": 14
      },
      {
        "host_id": "019412b0-0000-7000-8000-000000000001",
        "engram_server_id": "019412b0-0000-7000-8000-000000000002",
        "vault_id": "019412b0-0000-7000-8000-000000000101",
        "slug": "family-calendar",
        "display_name": "Family Calendar",
        "vault_kind": "shared_mind",
        "workspace_id": null,
        "read_only": false,
        "indexed": true,
        "effective_perms": ["read", "prime"],
        "max_classification": "internal",
        "write_policy": "require_approval",
        "policy_generation": 14
      }
    ]
  }
}
```

```json
{
  "frame": "event",
  "subscription_id": 7,
  "previous": 128,
  "sequence": 131,
  "body": {
    "event": "catalog_updated",
    "change": "bot_presence_changed",
    "host_id": "019412b0-0000-7000-8000-000000000001",
    "policy_generation": 14,
    "bot_id": "019412b0-0000-7000-8000-000000000020",
    "availability": "online",
    "workload": "working"
  }
}
```

### 3.5 Live Sync Edge Cases: Moves, Status, Duplicates, Gaps & Mid-Sync Reauth

Using Synapse's sparse stream rules (`crates/synapse/src/replay.rs`, [synapse.md](../protocol/synapse.md) §6.1):

| Scenario | Server Behavior | Client Behavior |
| --- | --- | --- |
| **Team move** (bot leaves Squad A, joins Squad B) | Emit a single atomic `team_moved` event carrying the updated bot, updated Squad B, and **either** updated Squad A **or an explicit removal** (`removed_squad_ids`) when Squad A's visible member count drops to `0` (or emit a `ResyncFrame` for a full snapshot). Never silently omit an emptied source squad. | Apply atomically in UI model so Squad A never remains as an empty folder; preserve focus on moved bot if still visible, else apply focus recovery (§5.4). |
| **Status / presence change** | Emit sparse `catalog_updated` with new `availability` / `workload` (or `engram_status` on `host_updated`). Never auto-change issue status. | Update row badge in place without rebuilding the window or clearing drafts. |
| **Duplicate event** | May occur on reconnect replay (`event.sequence <= last_applied`). | `SubscriptionStreamState::on_event` returns `StreamStep::Duplicate`; ignore without mutation or animation. |
| **Sparse cursor gap** | `event.previous != Some(last_applied)` (or `previous != None` when `last_applied` is `None`). | `SubscriptionStreamState::on_event` returns `StreamStep::GapResyncNeeded`; discard local delta buffer, resubscribe for a fresh `Snapshot`. |
| **Reauthorization during initial sync** | Policy/Circle/grant mutates between snapshot assembly and stream handoff, incrementing `policy_generation` (`G1 -> G2`). Server sends `ResyncFrame { reason: VisibilityRevoked }` immediately (never mixes `G1` snapshot rows with `G2` deltas). | Client tracks per-issuer `known_policy_generation[issuer]` via monotonic `max` merge (**never** `+= 1`) and a connection/profile-wide `client_fence_epoch` (§6.1). On `VisibilityRevoked`, bump `client_fence_epoch`, discard the partial snapshot and in-flight RPCs, and resubscribe; when the fresh snapshot arrives, verify every `hosts[]` entry has `policy_generation >= known_policy_generation[host_id]`, merge via `max`, and drop any frame below floor. |
| **Binding change on reconnect** | `CursorBinding` `(service, host_id, tls_fingerprint, log_id, role, principal)` (extended with `(profile_id, workspaces_by_host)` for `Catalog`) differs from `ServerHello`. | `validate_client_resume` returns `DiscardAllAndSnapshot`; purge all cached catalog state, cursors, presence, and pending writes before resubscribing. |

---

## 4. Memory & Vault Ownership Contract

### 4.1 Zero Path Wiring: Logical Addressing Across Three Vault Classes

Connecting members **never** configure filesystem paths, SSH mounts, or local directory mappings to read or collaborate on family/org memory. Every Engram Vault is addressed logically over Synapse:

| Vault Class (`VaultKind`) | Synapse Scope | Workspace Ceiling | Discovery & Ownership Experience |
| --- | --- | --- | --- |
| **Always-accessible mounts** (`mounted_dir`) | `DocumentScope::Mounted { mount_id, relative_path }` | `Global` (all workspaces) | Discovered once per authorized Engram server; appears under **Docs / Vaults → Mounts** regardless of which workspace is active. Opened server-side with `O_NOFOLLOW` rejecting symlink escapes and `..` segments ([authorization.md](authorization.md) §1.5). |
| **Active-workspace documents** (`workspace_docs`) | `DocumentScope::Workspace { workspace_id, folder_id, visibility }` | `WorkspaceOnly(workspace_id)` | Multica-style hierarchical folders, versioned Markdown docs, and threaded review comments strictly isolated to their owning `(host_id, workspace_id)`. Cross-workspace IDs return `ErrorCode::NotFound` (`INV-AUTH-04`). |
| **Circle-scoped & agent memory** (`shared_mind`, `agent_mind`) | `MemoryScope` / `MindScope` (`Person`, `Agent`, `Project`, `Organization`) | Vault / Circle / Bot | Unmerged Markdown memory stores tagged with `mind` and `mind_name`. Shared family/project/org minds are browsable where `read` is granted; bot-private `agent_mind` stores are visible only to authorized callers (e.g. `circle:owner` in `personal`, or explicit grants in `standard`/`organization`). |

### 4.2 Proposed Vault Ownership Descriptor & Two-Hop Federated Mediation

Each authorized Vault exposed to a client carries a `VaultOwnershipDescriptor` (returned by `ListVaults` and `Catalog` snapshots):

| Field | Type | Purpose |
| --- | --- | --- |
| `host_id` | `HostId` | Owning Soma Node mediating access and minting `ScopeAssertion`s for this Vault. |
| `engram_server_id` | `Uuid` | Backing `engramd` server identity (source provenance). |
| `vault_id` | `VaultId` | Immutable Vault UUID. |
| `slug` / `display_name` | `String` | Human-readable label (e.g. `recipes`, `Family Recipes`). |
| `vault_kind` | `VaultKind` | `mounted_dir` \| `workspace_docs` \| `agent_mind` \| `shared_mind`. |
| `workspace_id` | `Option<WorkspaceId>` | Populated for `workspace_docs` so clients know which host workspace scopes content calls. |
| `read_only` | `bool` | Authoritative server clamp (`true` forces `effective_perms ⊆ {read, prime}`). |
| `indexed` | `bool` | Whether full-text/cue search indexing is enabled. |
| `effective_perms` | `BTreeSet<VaultPerm>` | Normalized intersection of `read`, `prime`, `write`, `admin` for this caller. |
| `max_classification` | `DataClassification` | `public` \| `internal` \| `confidential` \| `restricted`. |
| `write_policy` | `String` | `auto_within_audience` or `require_approval` (surfaces human promotion gates). |
| `policy_generation` | `u64` | Authoritative epoch of `host_id` at evaluation time. |

**Two-hop federated mediation (`ScopeAssertion` issuer invariant):**
- In `crates/engram/src/authz.rs` (`intersect_vault_scope`), a remote host's `engramd` (`RE`, e.g. `home-nas-engram` or `core-acme-engram`) verifies `assertion.issuer_host_id` against `[trust.issuers]` and `vault.allowed_issuers`, which trust **only the remote host's own `somad` (`RN.host_id`)**—never every member's workstation (`LN.host_id`).
- Therefore:
  - **Local Vaults (`host_id == LN.host_id`):** `UI` → `LN` (`ScopeAssertion(issuer = LN.host_id)`) → `LE`.
  - **Federated Vaults (`host_id == RN.host_id`):** `UI` → `LN` (checks `outbound_grants.allowed_actions`) → `PeerTls` (`hops = 1`) → `RN` (checks `inbound_grants.allowed_actions`, intersects `RN`'s Circle grants with `inbound_grant.vault_ceiling`, and mints a fresh Ed25519 `ScopeAssertion(issuer = RN.host_id, TTL <= 60s)`) → `RE`.
- **Workspace Vault discovery vs. content confinement:** During `ListVaults` / `Catalog` discovery, `RN` enumerates `VaultOwnershipDescriptor` metadata across all workspaces `W` on `RN` passing `CompiledPolicy::can_view_workspace(W, actor, delegators)` (or narrowed to `workspaces_by_host[RN]` when supplied) so newly joined members immediately see authorized `workspace_docs` Vaults alongside their `workspace_id`. All content operations (`DocList`, `DocGet`, `DocSearch`, `DocCreate`, `DocEdit`) bind `ScopeAssertion.workspace_id = Some(target_workspace_id)` so `intersect_vault_scope` (`crates/engram/src/authz.rs:442`) enforces strict single-workspace isolation (`INV-AUTH-04`).

### 4.3 Browsing, Searching, Editing & Priming Semantics

All four operations flow strictly over Synapse via the local `somad` gateway (`EngramDocGateway` / proposed `vault_*` methods), returning `evaluated_epochs: BTreeMap<HostId, u64>` under `policy_epoch_fence`:

1. **Browse:** `ListVaults` discovers authorized Vaults across all three classes. `ListDocs` / `FolderList` / `ListMemories` traverse contents using `(host_id, vault_id)`, `DocId`, `FolderId`, `MountId`, and validated `RelativeDocPath` (`1..=512` chars, `/`-separated, rejecting leading `/`, empty segments, `.`, `..`, `\`, and NUL).
2. **Search:** `SearchDocs` / `Recall` executes **pre-scoring** admission in `engramd` (`admit_record` in `crates/engram/src/authz.rs`, [authorization.md](authorization.md) §3.5):
   - Stage 1: Partition-prune `.idx` postings (`O(1)` per Vault) unless required `VaultPerm` is in `EffVaultPerms(v)`.
   - Stage 2: Posting-scan audience check (`r.status == Active` and `VaultDefault` or `!V.is_empty() && V ⊆ r.audience_principals`).
   - Stage 3: Classification (`r.classification <= effective_max_classification`) and live recursive `read` check on every `source_ref` and `derived_from` (`MAX_SOURCE_REF_DEPTH = 8`).
   - Stage 4: Only admitted records enter BM25/cue scoring and top-`k` ranking. Unauthorized and missing IDs return identical `ErrorCode::NotFound`.
3. **Create / Edit:** Creation requests (`DocCreate`, `Remember`) carry `CommandId` (UUIDv4/v7) for idempotency and have **no** `base_revision` (matching `crates/synapse/src/engram/mod.rs`). Revisioned updates (`DocEdit`, `DocUpdate`, `DocMove`, `DocRestore`, `PatchMemory`) carry both `CommandId` and `base_revision` (optimistic concurrency returning `ErrorCode::RevisionConflict` on mismatch).
4. **Prime:** Early-turn `Prime` enforces `prime ∈ P => read ∈ P` (transparency invariant: nothing enters a model prompt that the channel's viewers could not directly read). `left_out` counts **only** admitted records dropped for token budget—never unauthorized records. Rendered `<memory>` items carry `mind` and `mind_name` provenance attributes ([synapse.md](../protocol/synapse.md) §9.2). When `engramd` is offline or times out during a turn, `prime_or_degrade` (`crates/engram-client/src/degraded.rs`) degrades cleanly to empty priming while propagating security/auth errors (`Forbidden`, `Unauthenticated`, `VersionMismatch`) as hard failures.

### 4.4 Effective Rights, Read-Only Clamps, `peer_tainted` Rules & Human Promotion Gates

`engramd` independently verifies `somad`'s `ScopeAssertion` signature, `policy_generation >= min_policy_generation`, issuer epoch freshness, and TTL, then computes:

```text
EffVaultPerms(v) = Norm(
    Grants(actor)[v]
    ∩ ⋂_{d in delegators} Grants(d)[v]
    ∩ ⋂_{u in channel_viewers} Grants(u)[v]
    ∩ WsCeiling(workspace_id, v)
    ∩ PeerCeiling(G_peer, v)
    ∩ LocalVaultCeiling(v)
)
```

- **Read-only clamp:** Whenever `v.read_only == true` (e.g., `vault:recipes`), `Norm()` strips `write` and `admin`. Any write attempt fails with `ErrorCode::MountReadOnly`—UI controls show a lock badge and `"Read-only mount"` reason.
- **`peer_tainted` bot turns vs. direct human Vault writes:**
  - Cross-host **bot/agent turns** carry `SensitiveTag::PeerTainted` (`taint.peer_tainted = true`); per `INV-AUTH-05` and `evaluate_writeback_gate` (`crates/engram/src/authz.rs:647-653`), `peer_tainted` turns are **hard-refused** (`ErrorCode::Forbidden`) from writing to memory Vaults.
  - Direct authenticated **human** Vault edits/promotions (`actor = (LN.host_id, Human, person_id)`, `delegators = []`, `integrity_tier = T1VerifiedHuman`, `vault_write ∈ allowed_actions`) are evaluated with `peer_tainted = false` under `inbound_grant.vault_ceiling` and the 4-rule promotion gate below.
- **Human promotion gates** ([authorization.md](authorization.md) §4.4, strictly top-to-bottom):
  1. **Hard refusal (`ErrorCode::Forbidden`):** missing `write`, `read_only`, `peer_tainted` turn, or secret scanner match (`sdt_`, `sbt_`, `spt_`, PEM keys, bearer/API keys).
  2. **Mandatory approval (`HeldForPromotionApproval`):** `publish_gate == "pull_request_and_approval"`, `write_policy == "require_approval"`, audience widening (`Readers(v_b) ⊄ A_turn`), outside `subject_ids`, or `integrity_tier < T2_Agent`. Enqueues a single-flight `ApprovalRequest` on the **Vault-owning host `RN`**, which can only be approved by an authenticated `RN`-local human operator (`approver_principal.issuer == RN.host_id`, `INV-AUTH-02`, `crates/somad/src/authz.rs:1049`).
  3. **Auto-admit:** only when rules 1–2 do not match and `write_policy == "auto_within_audience"`, `Readers(v_b) ⊆ A_turn`, `integrity_tier >= T2_Agent`, `!peer_tainted`.
  4. **Default fallback:** `HeldForPromotionApproval` (fail safe).

### 4.5 Ownership Grants No Implicit Admin Rights

Owning a local workstation, accepting a family/org invite, or having `read`/`write` access to a shared Vault grants **zero implicit `VaultPerm::Admin` rights**:
- `VaultPerm::Admin` (ACL/pin management, hard `forget`/tombstone with lineage rebuild, export/import, and declassification sign-off) is **exclusively** granted by explicit policy to local `human` principals (`issuer == RN.host_id`).
- Bots, harnesses, and remote `PeerTls` callers can **never** hold `VaultPerm::Admin` or satisfy `BotCapTier::Approve`.
- Clients display effective rights (`read`, `prime`, `write`, `admin`) explicitly from `VaultOwnershipDescriptor.effective_perms`, never inferred from UI role names.

---

## 5. UX Integration (Profiles, Spaces, Desktop & TUI)

### 5.1 Alignment with `OOS-24` (Profiles & Spaces)

`OOS-24` ([profiles-spaces.md](profiles-spaces.md), [ADR-0012](../adr/0012-profiles-spaces-and-bot-configurable-layout.md)) defines the Arc/Ardia-inspired **Profile → Spaces → Team Folders / Standalone Bots** sidebar hierarchy. This specification plugs directly into it:

- **Profile Isolation:** Each Profile scopes which nodes, Circles, bots, and Vaults are active for `actor ∩ delegator` evaluation. View state is keyed by `(account_id, profile_id, local_node_id, workspace_id, object_id)`. Unsent composer drafts are keyed by `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)`. Including `profile_id` ensures two Profiles under the same account viewing the same host, workspace, session, and thread remain strictly disjoint and never leak drafts, cached Vault hits, or bots across Profiles.
- **Server-Owned Spaces:** Spaces and placements (`team_folder` vs `standalone`) are stored on `somad` and served over Synapse. Newly enrolled family or organization peers populate authorized Spaces automatically without requiring manual local sidebar setup.
- **Visible Lead First (No Placeholder):** Inside a collapsible Team/Squad folder, `visible_lead_bot_id` (when non-`null`) pins to the top of the folder. If the lead is `internal`, `private`, or unauthorized, it is omitted completely with **no placeholder row**, and remaining visible members render in deterministic order.
- **Standalone Bots:** Authorized bots with empty `squad_ids` (or `placement == "standalone"`) appear cleanly alongside team folders inside the Space.

### 5.2 Soma Desktop (`apps/desktop`) & Soma TUI (`apps/tui`) Surface Mapping

Reconciling with [soma-clients.md](../design/soma-clients.md) (no dual-rail chrome, no fourth pane, no Highlands/dither styling):

| Concept | Soma Desktop (GPUI, `232 pt` sidebar / `48 pt` toolbar / `360 pt` inspector) | Soma TUI (Ratatui, `22`-col wide / `120×36`, `80×24`, `60×16`) |
| --- | --- | --- |
| **Local node & peer pill** | Toolbar pill `soma@local` (`ExternalService` / `DesktopManaged`, peer count). Opens Settings → Infrastructure (Soma Nodes, Circles, Vaults, Peer Grants, Tailscale). | Header bar shows `soma@local`, active Profile/Space, and `[PEERS: N]` / `[OFFLINE]`. |
| **Spaces & Bots** | Profile switcher + Spaces inside the `232 pt` sidebar. Collapsible squad folders (visible lead pinned first) alongside standalone bots. Dual badges: **Availability** + **Workload**. | Mirror order inside `22`-col sidebar (`120×36`) or `g` switcher (`< 120×36`). Text markers `[ONLINE]`, `[WORKING]`, `[OFFLINE]` (ASCII/no-color safe). |
| **Docs / Vaults** | Top-level `Docs / Vaults` nav grouped cleanly into **Mounts (all workspaces)**, **Workspace Docs**, and **Shared / Agent Minds**. Shows source host badge, effective perms chips (`read`, `prime`, `write`, `admin`), lock icon for `read_only`, and promotion-gate banner on approval-required writes. | Same three groups in navigable tree; `[RO]`, `[R/P]`, `[R/P/W]`, `[APPROVAL REQ]` plain-text labels; full-pane reader/editor with `Esc` Back. |
| **Onboarding / Invite** | Settings → Infrastructure → **Accept Invite** / **Create Invite** (local operator only). Shows all 5 trust stages cleanly (Reachability → Pin → Identity → Circles → Bilateral Grants). | `:invite` / Settings screen displaying the exact same 5-stage progress and clear expiry/retry errors. |

### 5.3 Empty Access vs. Unavailable Service

Clients MUST clearly distinguish these two states per host—never showing a blank list or generic error:

| State | Condition | UI Presentation (Desktop & TUI) |
| --- | --- | --- |
| **Empty access (healthy)** | Local `somad` is online, peer enrollment is active (`host.availability == "online"`), `host.engram_status == "online"`, and the caller genuinely has `0` authorized bots, squads, or Vaults on that host (e.g., an org peer enrolled with `vault_ceiling = {}`). | Calm empty state: `"Connected to <host> · No Vaults or bots shared with your account yet."` Primary action: `View Peer Grants` / `Request access` (no retry spinner). |
| **Unavailable service** | Local `somad` disconnected, peer unreachable over Tailscale (`host.availability == "offline"`), or that host's `engramd` offline (`host.engram_status == "unavailable"` / `ErrorCode::EngramUnavailable` / `ErrorCode::Unavailable`). | Explicit inline status banner scoped to the affected host: `"Engram unavailable on <host> — last synced <timestamp>"` or `"Peer <host> unreachable over Tailscale"`. Primary action: `Retry`. Local Vaults and unaffected peers stay fully usable. |

### 5.4 Focus Recovery When a Selected Item Disappears

When a selected bot, squad folder, Space, or Vault disappears due to a team move, deletion, or revocation:

1. Preserve any unrelated compose draft and do **not** steal focus from an active modal or editor unless that modal targets the revoked resource itself.
2. Move keyboard focus deterministically in [soma-clients.md](../design/soma-clients.md) §5.2 order:
   1. **Next visible sibling** in the current list/folder.
   2. **Previous visible sibling** if the removed item was last.
   3. **Pane heading** (e.g., Space or Docs / Vaults header) if the list is now empty.
3. Announce the transition via accessible label (Desktop) / status bar notice (TUI), e.g., `"Hearth is no longer available — moved focus to Tutor."`

---

## 6. Revocation Fencing, Purge & Disconnected Freshness

### 6.1 Client Revocation Fence & Purge State Machine

Revoking a member's Circle access, shrinking a Vault grant, or running `soma peer revoke` triggers an immediate client-side fence-and-purge sequence:

```mermaid
stateDiagram-v2
  [*] --> Active
  Active --> Revoking : ResyncFrame(VisibilityRevoked) or higher issuer policy_generation
  Revoking --> Fenced : 1. Bump connection/profile client_fence_epoch (merge issuer gen via max only)
  Fenced --> Quarantined : 2. Cancel in-flight RPCs & streams\nImmediately hide unverified data, clear cursors & suspend sends
  Quarantined --> Resnapshot : 3. Resubscribe with fresh snapshot (after = null)
  Resnapshot --> Revalidate : 4. Snapshot applied (merge policy_generation via max)\nExact-resolve unlisted targets (e.g., private bots)
  Revalidate --> Active : 5. Purge confirmed losses only, restore authorized drafts & focus
  Active --> StaleHidden : Disconnect / freshness lease expired
  StaleHidden --> Resnapshot : Reconnect + fresh ServerHello & authorization
```

Exact required client steps on revocation:

1. **Fence stale responses across BOTH subscriptions and one-shot RPCs (never increment server epochs client-side):**
   - Because `crates/synapse/src/envelopes.rs` `ResyncFrame` carries only `{ subscription_id, reason, high_water }` (no `issuer_host_id` or `policy_generation`), and one-shot RPCs (`SearchDocs`, `GetDoc`, `ListVaults`, `GetCatalog`) use `RequestId` without a `SubscriptionId`, fencing MUST operate at two complementary layers:
     1. **Connection/Profile-wide `client_fence_epoch: u64`:** Stamped on **every** outbound RPC (`pending_rpcs[req_id].sent_at_fence_epoch`) and every subscription (`subs[sub_id].sent_at_fence_epoch`). Receiving `ResyncFrame { reason: VisibilityRevoked }` on *any* stream (or observing a higher `policy_generation` for any host) increments `client_fence_epoch` (never `policy_generation += 1`, which would overshoot `14 → 16` when two streams resync for one `14 → 15` server bump). Every delayed RPC reply or stream frame whose `sent_at_fence_epoch < client_fence_epoch` is **silently discarded** upon arrival.
     2. **Authoritative per-issuer epoch floor (`known_policy_generation: BTreeMap<HostId, u64>`):** Updated strictly via **idempotent monotonic merge** `known_policy_generation[issuer] = max(known_policy_generation[issuer], frame_gen)` from `hosts[].policy_generation` on snapshots, `(host_id, policy_generation)` on events, and `evaluated_epochs: BTreeMap<HostId, u64>` on `policy_epoch_fence` RPC responses. Any RPC response or event reporting an epoch `< known_policy_generation[issuer]` is dropped even if it raced ahead of `ResyncFrame`.
2. **Cancel affected operations & immediately hide/suspend (quarantine, no speculative draft deletion):**
   - Abort in-flight searches, doc loads, priming calls, and stream subscriptions stamped below `client_fence_epoch`.
   - **Immediately hide** unverified UI trees, `⌘K` / `:` Quick Find entries, cached doc bodies, headings, search snippets, memory records, and in-memory priming `<memories>` buffers.
   - Clear persisted `CursorBinding` sequences for affected subscriptions (`after = null` on resync).
   - **Suspend** outbound sends and queued offline writes. Do **not** delete unsent composer drafts or queued writes yet, because `ResyncFrame` carries no per-entity revocation list.
3. **Resnapshot:** Re-open subscriptions without a cursor (`after: None`) at the new `client_fence_epoch`. Every enrolled or contributing host MUST appear in `hosts[]` with its authoritative `policy_generation` — **even when that host has zero visible bots, squads, or Vaults**. Accept the fresh `SnapshotEnvelope` provided every entry in `hosts[]` satisfies `host.policy_generation >= known_policy_generation[host.host_id]`. Merge the fresh epochs via `max(...)`.
4. **Revalidate unlisted targets (never treat `Catalog` absence as revocation):** Because authorized **private** bots are omitted from `Catalog` ([authorization.md](authorization.md) §1.2, §3.3 above), clients MUST NOT delete drafts based on `cached - catalog`. For any quarantined draft or queued write whose target is absent from the refreshed `Catalog`, revalidate it under the current `profile_id` and `client_fence_epoch` via exact resolve (`resolve_bot` / resource permission check). Keep unresolved targets **hidden** with sends **suspended**; preserve targets confirmed still authorized; mark denied/missing targets as confirmed revoked.
5. **Selective purge & focus recovery:** Purge cached views, recall hits, queued offline writes (surface a clear non-secret notice: `"1 pending write was cancelled because access was revoked"`), and unsent composer drafts scoped to the confirmed-revoked `(account_id, profile_id, host_id, workspace_id, session_id, thread_id)`. Apply focus recovery (§5.4) if the selected item disappeared.

### 6.2 Durable Engram Acknowledgement (`authorization.md` §5.3)

Server-side revocation strictly follows the 6-step fail-closed commit sequence in [authorization.md](authorization.md) §5.3 (`revoke_enrollment` in `crates/somad/src/transport/peer_tls.rs`):

1. `fsync` the updated registry file (incremented `policy_generation: u64`, `pending_invalidation = true`, deleted `enrollment_id` if peer revoked) and its parent directory.
2. Close active `PeerTls` sockets bound to the revoked `enrollment_id`.
3. Emit `ResyncFrame { reason: VisibilityRevoked }` on affected client streams (triggering §6.1).
4. Cancel queued/staged unstarted turns prior to priming or harness launch.
5. Push `InvalidatePolicyGeneration { issuer_host_id, min_generation }` to `engramd` and wait for `engramd` to **`fsync`** its new `min_policy_generation` floor, drop cached `ScopeAssertion`s, and return durable acknowledgement (`PolicyGenerationInvalidated`).
6. Clear `pending_invalidation` with `fsync` on `somad` and **only then** acknowledge the revocation as complete.

If step 5 fails, times out, or is delayed, `somad` returns `RevokeOutcome::PendingEngramAck`, refuses to acknowledge completion, stops minting new `ScopeAssertion`s for affected turns, and replays `InvalidatePolicyGeneration` on startup. Independently, `engramd` fails closed (`ErrorCode::Unavailable`) whenever issuer epoch freshness exceeds `max_assertion_ttl_secs` (`<= 60s`). If `fsync` fails during revocation, `somad` forces the peer subsystem into `OfflineFailClosed` in memory until verified on reopen (`INV-AUTH-10`).

### 6.3 Disconnected Clients & Loss-of-Freshness Rules

When a client loses connectivity to its local `somad` (or a peer host disconnects over Tailscale) and the active authorization freshness lease expires (`max_assertion_ttl_secs` or heartbeat timeout):

| Data Class | While Disconnected After Loss of Freshness | On Reconnect |
| --- | --- | --- |
| **Non-sensitive shell chrome** (navigation labels, `soma@local` status, offline banner, unsent personal drafts in unaffected local Profiles) | Remains visible with `[OFFLINE]` / last-synced timestamp. | Kept intact. |
| **Circle-scoped / family / org Vault content, doc bodies, search hits, memory snippets** | **Hidden immediately** behind an offline/freshness placeholder (`"Reconnect to verify access"`). Never served stale to avoid post-revocation display. | **Requires fresh authorization** (`ServerHello` + fresh `Catalog` / `Vault` snapshot at current `hosts[].policy_generation`) before redisplay. |
| **Derived priming `<memories>` / cached effective-rights badges** | **Cleared / masked as `unknown`.** | Recomputed from fresh `ScopeAssertion` / `VaultOwnershipDescriptor`. |
| **Pending writes** | **Not silently replayed.** Held only if non-revoked and explicitly visible; purged immediately if reconnect reports `VisibilityRevoked` or lower/changed binding. | Re-validated against new `policy_generation` and user confirmation if outcome was unknown. |

---

<a id="7-security--threat-review"></a>
## 7. Security Considerations & Threat Review

| Threat | Mitigation in This Spec |
| --- | --- |
| **Unpinned `PeerTls` bootstrap deadlock or pre-auth DoS** | Two-step `ALPN synapse-invite/1` (server-pinned TLS 1.3 + `MAX_PRE_AUTH_CONNECTIONS` + `SourceBucket` lockout + RFC 9266 Ed25519 & `spt_` HMAC proof) → mutual-SPKI `ALPN synapse-peer/1`, preserving `PinnedSpkiClientVerifier` without unauthenticated open pins. |
| **Cross-host `ScopeAssertion` forgery or `peer_tainted` memory poisoning** | Two-hop mediation: target `RN` mints `ScopeAssertion(issuer = RN.host_id)` verified against `RE`'s `[trust.issuers]`; `peer_tainted` bot turns are hard-refused from memory writes (`INV-AUTH-05`); promotion gates require `RN`-local human `ApprovalAttestation` (`INV-AUTH-02`). |
| **Confused-deputy catalog or Vault probe** | Pre-emission filtering on `Catalog`, `visible_counts`, `visible_lead_bot_id`, and `engramd` 4-stage `admit_record` inside `.idx` posting scan (`INV-AUTH-03`). |
| **Invite replay or obsolete grant restoration on retry** | Single-use `spt_<64-hex>` bound to RFC 9266 channel binding, `UUIDv5(sender_host_id, sender_command_id)` receipt lookup before expiry check, separation of historical receipt from live `current_authorized_grants`, and non-reactivating `synapse-invite/1` `GetInviteReceipt` after revocation. |
| **Existence oracle on hidden bots / team leads / Vaults** | `private` omitted from lists and exact-match only; `internal` omitted everywhere (`INV-AUTH-08`); hidden team lead returns `null` with no placeholder; unauthorized Vault/doc IDs return `ErrorCode::NotFound`. |
| **Delayed one-shot RPC reply / multi-stream mid-revocation race (TOCTOU)** | Connection/profile-wide `client_fence_epoch` (stamping every `RequestId` and `SubscriptionId`) + per-issuer `evaluated_epochs` / `hosts[].policy_generation` monotonic `max` merge drops delayed `SearchDocs` replies without overshooting server epochs; `engramd` `fsync`s `min_policy_generation` before revocation completes (`INV-AUTH-10`). |
| **Unnegotiated extension downgrade / bypass** | `invite_onboarding`, `federated_catalog`, `vault_ownership_query`, and `policy_epoch_fence` must be negotiated in `ServerHello`; unsupported methods return `ErrorCode::UnsupportedCapability`. |
| **Client-side path traversal / cross-workspace bleed / outage confusion** | Logical `VaultId`/`MountId`/`RelativeDocPath` addressing; `workspaces_by_host` discovery paired with single-workspace `ScopeAssertion.workspace_id` content confinement (`INV-AUTH-04`); per-host `hosts[].engram_status` distinguishes healthy `vault_ceiling = {}` empty access from `ErrorCode::EngramUnavailable`. |

---

## 8. Conformance & Future Runtime Verification Matrix

**Future runtime verification target:** **Soma Desktop** (`apps/desktop`) and **Soma TUI** (`apps/tui`) connected via **one local Soma Node** paired over Tailscale to a **household Soma Node** with **Engram** (using the **Maya** and **Leo** principals from [authorization.md](authorization.md) §3.3), plus an **organization peer** configured with an empty `vault_ceiling = {}`.

*No runtime implementation or UI code is included in this spec-only PR.*

| # | Test Case | Setup / Action | Required Pass Condition |
| --- | --- | --- | --- |
| 1 | **Personal startup** | Boot fresh local `somad` (`mode = "personal"`) + embedded `engramd`, open Desktop & TUI. | Zero manual path wiring; `owner` Circle compiled; local bots and `~/Notes` mount discovered over Synapse. |
| 2 | **Two-step ALPN invite acceptance & fresh-connection receipt recovery** | Maya accepts valid invite from `home-nas` via local Node (`synapse-invite/1` Stage 2a → `synapse-peer/1` Stage 2b). Simulate lost reply and reconnect on a **fresh connection** using the same `CommandId` (a) after `expires_at`, (b) after an operator removes `vault_search` at revision 3, and (c) after `revoke_enrollment` removes `LN`'s SPKI pin. | Enrollment starts empty at `grant_revision = 1`; fresh reconnect reaches `GetInviteReceipt` (via `synapse-peer/1` while live, or `synapse-invite/1` after SPKI pin deletion without re-pinning); (a) returns committed receipt + live state; (b) reconciles to revision 3 (`vault_search` omitted); (c) returns `status: "revoked"`, `current_authorized_grants: []`, and never reactivates. |
| 3 | **Expired uncommitted invite failure** | Redeem uncommitted first-use invite with `now >= expires_at`. | Rejected (`ApprovalExpired` / `InvalidPairingCode`); zero Circle entries, zero grants, uncommitted Stage 2a enrollment removed. |
| 4 | **Shared bot, remote workspace & recipes discovery** | Leo connects to `home-nas` via local Node before knowing `home-nas`'s `WorkspaceId`s. | `hearth@home-nas` (`effective_tier: chat`), `tutor@home-nas` (`effective_tier: act`), `recipes` (`read_only: true`, `effective_perms: [read, prime]`), and `ws-homework` (`workspace_docs` with `workspace_id` populated) appear on Desktop and TUI via two-hop `RN`-minted `ScopeAssertion`. |
| 5 | **No `parents-finance` leak (Leo & mixed channel)** | Leo searches/queries `parents-finance`; Maya prompts `hearth` in mixed family channel `V = {maya, leo}`. | `parents-finance` returns `NotFound` / zero hits and **never** enters priming `<memories>` or increments `left_out`. |
| 6 | **Hidden team lead leaves no placeholder** | Configure squad with `leader_bot_id` set to `internal` or unauthorized bot. | `visible_lead_bot_id` is `null`; Desktop team folder and TUI list render **no placeholder row**; visible members remain ordered. |
| 7 | **Revocation during one-shot `SearchDocs` + multi-stream resync + empty host epoch** | Trigger slow one-shot `SearchDocs` RPC (`RequestId` without `SubscriptionId`) on a shared Vault; revoke access (`14 → 15` on `home-nas`, emitting two `VisibilityRevoked` resyncs across two streams) while a second org host at generation `42` loses its last visible row; deliver delayed pre-revocation `SearchDocs` response; reconnect. | Revocation waits for `engramd` `fsync` ack; client bumps connection/profile-wide `client_fence_epoch` (never `14 → 15 → 16`), discards the delayed subscription-less `SearchDocs` reply via `sent_at_fence_epoch` / `evaluated_epochs`, verifies `hosts[].policy_generation` for **both** `home-nas` (`15`) and the empty org host (`42`), purges views/context/cursors/queued writes, restores **zero revoked data**, and recovers focus cleanly. |
| 8 | **Loss-of-freshness offline behavior** | Disconnect local Node from `home-nas` past `max_assertion_ttl_secs`. | Private/Circle-scoped Vault content and priming buffers hide behind freshness notice; redisplay requires fresh authorization on reconnect. |
| 9 | **Org peer with empty `vault_ceiling = {}` & independent `engram_status`** | Connect org peer enrolled with `inbound_grants.vault_ceiling = {}` while `engramd` is healthy; then stop org `engramd` while local `engramd` stays online. | Healthy state renders calm **empty access** (not `engram_unavailable`) and emits the org host in `hosts[]` with `policy_generation` + `engram_status: "online"`; stopping org `engramd` flips only that host's `engram_status` to `"unavailable"` while local Vaults remain usable. |
| 10 | **Unnegotiated extension fail-closed** | Client requests `federated_catalog` / `vault_ownership_query` against a peer lacking those capabilities, lacking `policy_epoch_fence`, or lacking `allowed_actions`. | Fails closed with `UnsupportedCapability` / `Forbidden`. |
| 11 | **Read-only clamp, `peer_tainted` refusal & no implicit admin** | Leo or Maya attempts write to `recipes` (`read_only: true`), triggers a `peer_tainted` cross-host bot turn attempting memory write-back, or calls `admin` forget without local `RN` `VaultPerm::Admin`. | `recipes` write fails with `MountReadOnly`; `peer_tainted` memory write fails with `Forbidden`; `admin` action fails with `Forbidden`. |
| 12 | **Live sync edge cases** | Move last visible bot from Squad A to Squad B, update presence, replay duplicate event, inject sparse cursor gap, and bump `policy_generation` during initial snapshot. | Atomic `team_moved` removes empty Squad A (`removed_squad_ids`, no stale empty folder), duplicates suppressed, gap forces snapshot resync, mid-sync reauth fences with `client_fence_epoch` and resnapshots at `G2`. |
