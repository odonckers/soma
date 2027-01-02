# Circles, Vaults & Federated Authorization Specification

| Field | Value |
| --- | --- |
| **Spec ID** | `SOMA-SPEC-AUTHZ` |
| **Version** | `1.0.0` |
| **Status** | Living Specification |
| **Governing ADRs** | [ADR-0005](../adr/0005-engram-dual-scope-documents-and-vaults.md), [ADR-0006](../adr/0006-circles-vaults-obo-federated-authorization.md), [ADR-0008](../adr/0008-cognitect-adrs-and-openid-living-specifications.md), [ADR-0009](../adr/0009-glass-box-xdg-and-zero-friction-ux.md), [ADR-0010](../adr/0010-interoperable-task-backends.md), [ADR-0012](../adr/0012-profiles-spaces-and-bot-configurable-layout.md), [ADR-0013](../adr/0013-pairing-mode-multi-human-group-chat.md), [ADR-0015](../adr/0015-glass-box-lightweight-ontology-in-engram-vaults.md) |
| **Normative References** | RFC 2119, RFC 8174, [`.ael/system.k`](../../.ael/system.k), [synapse.md](../protocol/synapse.md), [onboarding-discovery.md](onboarding-discovery.md), [terminology.md](terminology.md), [profiles-spaces.md](profiles-spaces.md), [group-chat-pairing.md](group-chat-pairing.md) |

This document defines Soma's unified authorization, memory-scoping, and cross-stack federation model. It enables a single self-hostable stack—**Soma Node** (`soma` / `somad`) and **Engram** (`engram` / `engramd`)—to scale from **personal** workstations to **families** and **organizations** with deny-by-default security and zero runtime backdoors.

> **Status:** Canonical architecture specification feeding into `OOS-6` (`somad` TOML authorization topology) and `OOS-8` (`engramd` Vault storage, recall, and priming enforcement). Internal crate names (`crates/somad`, `crates/engram`, `crates/synapse`) are referenced for implementation clarity; user-facing and CLI terminology uses **Soma Node** (`soma`) and **Engram** (`engram`).

## Table of Contents

- [1. Principal, Circle, and Vault Data Model & Trust Boundaries](#1-principal-circle-and-vault-data-model--trust-boundaries)
  - [1.1 Architectural Split: Single-Owner State & Signed Capability Envelope](#11-architectural-split-single-owner-state--signed-capability-envelope)
  - [1.2 Cryptographic Principals (`Principal`)](#12-cryptographic-principals-principal)
  - [1.3 Circles (`CircleId`)](#13-circles-circleid)
  - [1.4 Bot Capability Tiers & Directional Topology (`somad`)](#14-bot-capability-tiers--directional-topology-somad)
  - [1.5 Vaults (`VaultId` in `engramd`)](#15-vaults-vaultid-in-engramd)
  - [1.6 Trust Boundaries (`TB-1` – `TB-4`)](#16-trust-boundaries-tb-1--tb-4)
  - [1.7 External Trackers (`TrackerId` & `TrackerPerm` in `somad`)](#17-external-trackers-trackerid--trackerperm-in-somad)
- [2. Concrete TOML Configuration Schema & Progressive Topologies](#2-concrete-toml-configuration-schema--progressive-topologies)
  - [2.1 `somad.toml` Field-Level Schema](#21-somadtoml-field-level-schema)
  - [2.2 `engram.toml` Field-Level Schema](#22-engramtoml-field-level-schema)
  - [2.3 Deterministic `mode = "personal"` Compile-Time Expansion](#23-deterministic-mode--personal-compile-time-expansion)
  - [2.4 Worked Example A — Personal Workstation (`mode = "personal"`)](#24-worked-example-a--personal-workstation-mode--personal)
  - [2.5 Worked Example B — Family Household Stack (`mode = "standard"`)](#25-worked-example-b--family-household-stack-mode--standard)
  - [2.6 Worked Example C — Organization & Federated Topology (`mode = "organization"`)](#26-worked-example-c--organization--federated-topology-mode--organization)
  - [2.7 Declarative External Tracker Bindings (GitHub, GitLab, Redmine, Stdio Plugins)](#27-declarative-external-tracker-bindings-github-gitlab-redmine-stdio-plugins)
- [3. OBO Effective-Scope Evaluation, Hop Limits, & `engramd` Enforcement](#3-obo-effective-scope-evaluation-hop-limits--engramd-enforcement)
  - [3.1 Authoritative `AuthContext` vs. Display `Origin`](#31-authoritative-authcontext-vs-display-origin)
  - [3.2 Monotonic Effective-Scope Lattice Equations](#32-monotonic-effective-scope-lattice-equations)
  - [3.3 Family Worked Evaluation Proof Table](#33-family-worked-evaluation-proof-table)
  - [3.4 Hop-Limit & Worker-Depth Invariants](#34-hop-limit--worker-depth-invariants)
  - [3.5 `engramd` Pre-Retrieval Index-Level Enforcement Contract](#35-engramd-pre-retrieval-index-level-enforcement-contract)
  - [3.6 Cross-Stack OBO Priming & Promotion Sequence](#36-cross-stack-obo-priming--promotion-sequence)
- [4. Write-Back Tainting, Consolidation Confinement, & Promotion Gates](#4-write-back-tainting-consolidation-confinement--promotion-gates)
  - [4.1 Monotonic Turn Taint State (`TaintLabel`)](#41-monotonic-turn-taint-state-taintlabel)
  - [4.2 Default Narrowest-Scope Auto-Capture & Hard Refusals](#42-default-narrowest-scope-auto-capture--hard-refusals)
  - [4.3 Per-Audience Consolidation ("Dreaming") Invariant](#43-per-audience-consolidation-dreaming-invariant)
  - [4.4 Shared-Vault Promotion & Declassification Gate](#44-shared-vault-promotion--declassification-gate)
  - [4.5 External Tracker Secret Hygiene, Env Scrubbing, & Log Redaction (`INV-TRACKER-SECRET-HYGIENE`)](#45-external-tracker-secret-hygiene-env-scrubbing--log-redaction-inv-tracker-secret-hygiene)
  - [4.6 Inbound External Tracker `T4_UntrustedExternal` Quarantine (`INV-TRACKER-UNTRUSTED-TAINT`)](#46-inbound-external-tracker-t4_untrustedexternal-quarantine-inv-tracker-untrusted-taint)
- [5. Cross-Stack Federation & Scoped Peer Grants](#5-cross-stack-federation--scoped-peer-grants)
  - [5.1 Out-of-Band Enrollment & Pairwise `PeerTls` Handshake](#51-out-of-band-enrollment--pairwise-peertls-handshake)
  - [5.2 Bilateral Attenuated Peer Grants](#52-bilateral-attenuated-peer-grants)
  - [5.3 Immediate Revocation & Fail-Closed Persistence](#53-immediate-revocation--fail-closed-persistence)
- [6. Threat Model & `.ael/` Invariants](#6-threat-model--ael-invariants)
  - [6.1 Threat Matrix (`T1` – `T8`)](#61-threat-matrix-t1--t8)
  - [6.2 Residual Boundaries](#62-residual-boundaries)
  - [6.3 Formal Invariant Catalog (`INV-AUTH-01` – `INV-AUTH-10`)](#63-formal-invariant-catalog-inv-auth-01--inv-auth-10)
  - [6.4 Ready-to-Encode `.ael/system.k` Specification](#64-ready-to-encode-aelsystemk-specification)
- [7. Conformance & Verification Matrix](#7-conformance--verification-matrix)
- [8. Security Considerations](#8-security-considerations)

## Requirements Notation

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"NOT RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as shown here.

---

## 1. Principal, Circle, and Vault Data Model & Trust Boundaries

### 1.1 Architectural Split: Single-Owner State & Signed Capability Envelope

Authorization enforces a strict **single-owner split** aligned with `.ael/system.k` crate boundaries (`somad -> {synapse, engram-client, soma-trackers}`, `soma-trackers -> {synapse}`, `engram -> {synapse}`, `soma-desktop/soma-tui -> {soma-client, synapse}`):

1. **`somad`** exclusively owns `[principals]`, `[circles]`, `[bots]` directional policies, `[trackers]` external tracker bindings and `0600`/Keychain secret loading, live channel viewer membership, multi-hop On-Behalf-Of (OBO) evaluation (`EffectiveTier`, `EffVaultPerms`, `EffTrackerPerms`), single-flight human approvals, and `[peers]` federated grants.
2. **`engramd`** exclusively owns `[vaults]` (`mounted_dir`, `workspace_docs`, `agent_mind`, `shared_mind`), record-level `audience`/`taint`/`source_refs` metadata, and pre-retrieval index-level admission filtering.
3. On every turn or document gateway call, `somad` computes the attenuated intersection scope and mints a short-lived (`<= 60s`), turn-bound Ed25519-signed `ScopeAssertion` (attaching `ApprovalAttestation` when human sign-off occurred). `engramd` verifies the issuer signature, `policy_generation` floor, and TTL, then intersects the assertion a **second time** with local `[vaults.<slug>]` ceilings (`read_only`, `max_classification`, `allowed_issuers`) and per-record `audience` **inside the posting scan**.

Replicating `[circles]` in both `somad.toml` and `engram.toml` is explicitly rejected because dual ownership creates a revocation drift window when removing members across daemons and violates `somad_engram_isolation`.

```mermaid
flowchart LR
  subgraph TB1["TB-1: Client ↔ Soma Node"]
    CLI["Soma Desktop / Soma TUI / Raybot"]
  end

  subgraph HOST_A["Host A (somad)"]
    AUTHZ["Policy & Circle Engine\n(principals, circles, bots, peers)"]
    OBO["OBO Evaluator\n(actor ∩ delegators ∩ viewers ∩ peer)"]
    MINT["ScopeAssertion Minter\n(Ed25519, TTL <= 60s)"]
    APPR["Single-Flight\nApproval Gate"]
    AUTHZ --> OBO --> MINT
    OBO --> APPR
  end

  subgraph TB2["TB-2: External Harness"]
    HARN["Agent Harness\n(loopback MCP, isolated worktree)"]
  end

  subgraph TB3["TB-3: Engram (engramd)"]
    VER["Assertion Verifier\n(sig, gen floor, TTL)"]
    CEIL["Vault Ceiling Intersect\n(read_only, max_class, allowed_issuers)"]
    IDX["Pre-Scoring Index Filter\n(partition prune, audience, source_refs)"]
    STORE["Markdown Vaults\n(mounted_dir, workspace_docs, minds)"]
    VER --> CEIL --> IDX --> STORE
  end

  subgraph TB4["TB-4: Peer Host B (somad)"]
    PEER["Remote Soma Node\n(PeerTls mTLS 1.3 + bilateral grants)"]
  end

  CLI -->|"LocalUnixOwner / PairedTls / GuestTls"| AUTHZ
  MINT -->|"engram-client (Unix / mTLS)"| VER
  HOST_A <-->|"Inert <memories> + tool MCP"| HARN
  HOST_A <-->|"PeerTls ALPN synapse-peer/1"| PEER
```

### 1.2 Cryptographic Principals (`Principal`)

Every identity in Soma is represented by the canonical tuple:

```text
Principal = (issuer: HostId, kind: PrincipalKind, id: Uuid)
```

Each principal maps bijectively to a human-readable handle `<slug>@<daemon_name>`, where `slug` and `daemon_name` are `1..=64` characters in `[a-z0-9-]`. Missing, expired, or ambiguous directory resolution fails closed.

| `PrincipalKind` | ID Type | Authentication Mechanism | Notes |
| --- | --- | --- | --- |
| `human` | `PersonId` (UUIDv4/v7) | `LocalUnixOwner` (kernel peer `euid == daemon_euid` checked before reading bytes), `PairedTls` (TLS 1.3 pinned DER SHA-256 + `sdt_<64-hex>` device token stored only as SHA-256 digest, bound to `ConnectionRole`: `Operator` \| `Observer`, or attenuated `Guest` allowlist per [tcp.md](../legacy/botd/specs/wire/tcp.md)), or enterprise OIDC `(oidc_issuer, oidc_sub)` mapped to `PersonId`. | Sole principal kind permitted to exercise `BotCapTier::Approve` or `VaultPerm::Admin`. |
| `bot` | `BotId` (explicit UUIDv4/v7) | Per-turn/session `sbt_<64-hex>` token (stored only as SHA-256 digest) or Ed25519 workload key on harness loopback/Unix endpoints. | Never derived from filenames. Separate workload principal (`Priming M8` in [priming.md](../legacy/botd/specs/priming.md)); never shares a human token. |
| `host` | `HostId` (UUIDv4/v7 + `DaemonName`) | `0600` Ed25519 signing keypair (`host.ed25519`) and TLS 1.3 certificate (`host.der` / `host.pk8`) pinned by SHA-256 SPKI/DER digest. | Survives machine migration only with its pinned key; key rotation requires explicit owner re-enrollment. |

#### Bot Contact Visibility

Bot visibility follows [contacts.md](../legacy/botd/specs/wire/contacts.md) with three levels:

| `contact` Value | `list_contacts` | `resolve_contact` | Reachability |
| --- | --- | --- | --- |
| `public` | Listed to authorized callers | Exact match | Any caller holding a matching grant tier |
| `private` *(default)* | Omitted | Exact match only | Authorized callers; unauthorized and non-existent queries return identical empty / `NotFound` |
| `internal` | Omitted (even for operators) | Omitted (even for operators) | **Exclusively** local bots listed literally by `BotId` in `internal_senders` **and** holding the literal target slug in `lateral`/`downward` policy. Circles, replies, and escalations never bypass `internal_senders`. |

### 1.3 Circles (`CircleId`)

Circles are the universal grouping primitive across deployment scales:

- **Personal:** `circle:owner` (singleton local owner).
- **Family:** `circle:family`, `circle:parents`, `circle:kids`.
- **Organization:** `circle:org-*`, `circle:team-*`, `circle:squad-*`, `circle:role-*`, `circle:external-*`.

Evaluation invariants:

- `members` enumerates explicit `human:<slug>` or `bot:<slug>` entries (or locally pinned remote principals `human:<uuid>@<peer>` / `bot:<uuid>@<peer>`).
- `includes` composes child `circle:<slug>` entries.
- The inclusion graph MUST be a cycle-free **DAG** with maximum depth `<= 8`. Cycles or unresolved references reject configuration load/hot-reload and fail closed.
- **Zero remote Circle injection:** Federated hosts never inject members into local Circles. Every remote member must match a locally pinned `(HostId, PrincipalKind, Uuid)`.

### 1.4 Bot Capability Tiers & Directional Topology (`somad`)

Bot actions are ordered in a strict total lattice (`read/chat → act → approve`, distinguishing read-only `observe` from conversational `chat` for paired observer tablets and guests):

```text
none (0) < observe (1) < chat (2) < act (3) < approve (4)
```

| Tier | Ordinal | Allowed Operations |
| --- | --- | --- |
| `none` | 0 | Denied. |
| `observe` | 1 | Read-only event subscriptions and authorized Vault `read`. |
| `chat` | 2 | Everything in `observe`, plus messaging/prompting permitted bots without filesystem/worktree mutations, external side effects, or bot delegation. |
| `act` | 3 | Invoke authorized harness tools, local repo worktrees, workflow transitions, permitted bot-to-bot calls, and scoped Vault `write` within effective OBO scope. |
| `approve` | 4 | Satisfy human sign-off gates (`ask_before`, destructive/external side effects, spend, `create_bot`, config changes, cross-server handoff release, and shared-vault promotion/declassification). |

**Hard Ceiling:** A `bot` principal's `tier_ceiling` is capped at `act`. `approve` sign-off can **only** be exercised by an authenticated local `human` principal in the target's `approvers` Circle—never by a bot, harness, or remote `PeerTls` daemon.

Directional bot-to-bot topology edges (`OOS-6`):

- `upward`: Escalations, task progress, and blocker reporting to a manager bot or human Circle.
- `lateral`: `message_bot` peer consultation and open-handoff coordination.
- `downward`: `hand_off_task`, `start_worker`, and supervision.
- `cross_server`: Outbound federated targets bound to `[peers.<alias>.outbound_grants]`.

### 1.5 Vaults (`VaultId` in `engramd`)

Every `engramd` storage unit is a named **Vault** (`vault:<slug>`, backed by an immutable UUIDv4/v7 `id`) of one of four `VaultKind`s:

| `VaultKind` | Synapse Scope | Workspace Ceiling | Storage & Access Characteristics |
| --- | --- | --- | --- |
| `mounted_dir` | `DocumentScope::Mounted` | `Global` (all workspaces) | Local filesystem Markdown tree opened with `O_NOFOLLOW`, rejecting symlink escapes and `..` segments. Optional `read_only = true` clamps effective permissions to `{read, prime}`. |
| `workspace_docs` | `DocumentScope::Workspace` | `WorkspaceOnly(workspace_id)` | Multica-style hierarchical folders, versioned Markdown docs, and review threads strictly isolated to `workspace_id`. Cross-workspace requests return `NotFound`. |
| `agent_mind` | `MemoryScope::Agent` | Bot-private | Per-bot isolated Markdown memory store (`minds/bot-<bot_uuid>/`), auto-provisioned for every declared bot. |
| `shared_mind` | `MemoryScope::Shared` | Vault-scoped | Unmerged durable Markdown memory store for an owner (`vault:owner-mind`), family/group (`vault:family-calendar`), project (`vault:payments-project-mind`, optionally synced to repo `.memory/` via PR gate), or organization. |

Minds are **never merged on disk**; priming slices each authorized vault within the turn's token budget and tags every `<memory>` block with `mind` and `mind_name`.

Typed Vault collections such as **Terminology** (`kind = "terminology"`, [terminology.md](terminology.md)) reuse these existing `VaultKind`s (`mounted_dir`, `workspace_docs`, `shared_mind`; excluding `agent_mind`) and add an optional per-Vault `glossary_tier ∈ { workspace, circle_org, family, personal }` for deterministic precedence without replicating `[circles]` in `engramd`.

#### Vault Permissions (`VaultPerm`)

| Permission | Operations | Constraints |
| --- | --- | --- |
| `read` | Explicit lookup, list, and search (`DocGet`, `DocList`, `DocSearch`, `MemoryRead`, `MemoryList`). | Required prerequisite for `prime`. |
| `prime` | Eligible for automatic early-turn `engramd` Priming (`Standing`, `Cued`, `Recent`). | **Transparency Invariant:** `prime ∈ P => read ∈ P`. Normalization strips `prime` whenever `read` is absent so no memory enters a model prompt that the channel's viewers could not directly read. |
| `write` | Create, append, edit, or supersede records. | Subject to `read_only == false` and Section 4 taint/promotion gates. |
| `admin` | Vault ACL/pin management, hard `forget`/tombstone (`derived_from` lineage purge/rebuild), import/export, and declassification sign-off. | Implies `{read, prime, write, admin}`; restricted to `human` principals. |

### 1.6 Trust Boundaries (`TB-1` – `TB-4`)

| Boundary | Endpoints | Transport & Auth Contract |
| --- | --- | --- |
| `TB-1` | Client (`soma-desktop`, `soma-tui`, `raybot`) ↔ `somad` | `LocalUnixOwner` (kernel `euid`), `PairedTls` (TLS 1.3 pinned DER + `sdt_` digest), or `GuestTls` (attenuated allowlist). |
| `TB-2` | `somad` ↔ External Harness | Loopback MCP + isolated worktree; `<memories>` framed as inert evidence (`Priming H3` in [priming.md](../legacy/botd/specs/priming.md)); zero direct disk access to `0700`/`0600` daemon stores. |
| `TB-3` | `somad` ↔ `engramd` | `engram-client` over Synapse Unix socket or mTLS carrying Ed25519-signed `ScopeAssertion`. |
| `TB-4` | `somad` Host A ↔ `somad` Host B | `PeerTls` mTLS 1.3, ALPN `synapse-peer/1`, pinned leaf SPKI + RFC 9266 `EXPORTER-Channel-Binding` Ed25519 transcript proof + bilateral grant check ([peer.md](../legacy/botd/specs/peer.md)). |
| `TB-5` | `somad` ↔ External Trackers & Stdio Plugins | Compiled `crates/soma-trackers` HTTPS (`rustls`) adapters for GitHub, GitLab, and Redmine + Stage 2 `env_clear()` stdio plugins (`tracker-provider-frame`). Evaluated strictly after `EffTrackerPerms` OBO admission; inbound unmapped authors carry `T4_UntrustedExternal` ([ADR-0010](../adr/0010-interoperable-task-backends.md)). |

### 1.7 External Trackers (`TrackerId` & `TrackerPerm` in `somad`)

Every external task backend declared in `somad.toml` is a named **Tracker** (`tracker:<alias>`, backed by an immutable UUIDv4/v7 `id`) bound per project via `[projects.<slug>.tracker]` ([ADR-0010](../adr/0010-interoperable-task-backends.md)). Only the project-owning `somad` communicates with the upstream tracker or holds its credentials; clients and federated peers consume `somad`'s pre-filtered Synapse projection.

#### Tracker Permissions (`TrackerPerm`)

| Permission | Implied Closure | Allowed Operations | Constraints |
| --- | --- | --- | --- |
| `read` | `{read}` | View projected issues/public comments (`GetIssue`, `ListProjects`, `Subscribe(Project \| Issue)`) and trigger coalesced conditional refresh (`sync_project`). | Absence of `read` returns indistinguishable `ErrorCode::NotFound`. Withholds confidential `visibility: "internal"` comments unless `write` (or `private_notes_circles` membership) is also held. |
| `comment` | `{read, comment}` | Post public issue comments upstream (`AddComment { visibility: "public" }`). | Bot turns additionally require `EffectiveTier >= act` (plus `ask_before` sign-off if `"tracker_comment"` is gated). |
| `write` | `{read, comment, write}` | Create, edit, and transition issues upstream (`CreateIssue`, `UpdateIssue`, `TransitionIssue`), update mapped relations/assignees, and read/write confidential `visibility: "internal"` notes (when `capabilities.private_notes == true`). | Bot turns additionally require `EffectiveTier >= act` (plus `ask_before` sign-off if `"tracker_write"` is gated). |
| `admin` | `{read, comment, write, admin}` | Rebind project tracker configuration, rotate secret references, clear conflict locks, and inspect `Settings → Infrastructure → Trackers` diagnostics. | Restricted strictly to local `human` principals (`actor.kind == Human` and `peer_ceiling.is_none()`). |

---

## 2. Concrete TOML Configuration Schema & Progressive Topologies

Both daemons use `schema_version = 1` and validate all UUIDs, Circle DAG acyclicity (depth `<= 8`), and unknown fields (`deny_unknown_fields`) at startup and hot-reload.

### Canonical XDG Storage Layout (`ADR-0009`)

On all Unix platforms—**including macOS** (never `~/Library/Application Support/Soma`)—Soma MUST store open-format configuration, data, state, caches, and runtime sockets under standard XDG Base Directory paths:

| Variable | Default (Linux & macOS) | Contents |
| --- | --- | --- |
| `$XDG_CONFIG_HOME/soma` | `~/.config/soma` | `somad.toml`, `engram.toml`, Profiles, Spaces, policies (TOML) |
| `$XDG_DATA_HOME/soma` | `~/.local/share/soma` | Engram Markdown Vaults, memories, `workspace_docs` |
| `$XDG_STATE_HOME/soma` | `~/.local/state/soma` | `owner.json` (`0600`), clocks, working-self state, durable tracker ID/alias maps & outbox receipts, audit logs (JSONL) |
| `$XDG_CACHE_HOME/soma` | `~/.cache/soma` | Disposable rebuildable search/priming indexes and conditional HTTP `ETag`/cursor caches (`trackers/`) |
| `$XDG_RUNTIME_DIR/soma` | `0700` `~/.local/state/soma/run` (fallback when unset) | Unix sockets (`somad.sock`), spawn locks (`desktop-spawn.lock`) |

Private keys and secrets MUST remain owner-only (`0600`) or use OS Keychain references.

### 2.1 `somad.toml` Field-Level Schema

| Table / Key | Type | Default | Description |
| --- | --- | --- | --- |
| `schema_version` | `u32` | *(required)* | Must be `1`. |
| `mode` | `"personal" \| "standard" \| "organization"` | `"personal"` | Selects compile-time expansion and mandatory policy checks. |
| `[host].id` | UUID | *(required)* | Logical `HostId`. |
| `[host].name` | slug (`1..=64`) | *(required)* | `DaemonName` for `<slug>@<daemon_name>`. |
| `[host].key_file` | path | *(required)* | `0600` Ed25519 signing keypair path. |
| `[host].tls_cert` / `tls_key` | path | optional | TLS 1.3 cert/key (`host.der` / `host.pk8`) when TCP/peer listeners are enabled. |
| `[host].listen_unix` | path | *(required)* | Local Unix socket path (`0600`). |
| `[host].listen_tcp` | `string[]` | `[]` | Client `PairedTls` bind addresses. |
| `[host].listen_peer` | `string[]` | `[]` | Federated `PeerTls` bind addresses (ALPN `synapse-peer/1`). |
| `[host].default_device_role` | `"observer" \| "operator"` | `"observer"` | Initial role assigned to newly paired devices. |
| `[defaults].max_hops` | `u8` | `4` | Host-wide maximum bot-to-bot delegation hops. |
| `[defaults].worker_max_depth` | `u8` | `3` | Maximum nested `start_worker` depth. |
| `[defaults].workers_per_task` | `u16` | `32` | Maximum spawned workers per parent task. |
| `[defaults].require_grant_expiry_for_peers` | `bool` | `false` (`true` in `organization`) | Rejects peer grants lacking `expires_at`. |
| `[engram].socket` / `tcp_addr` | path / addr | optional | Endpoint for `engram-client`. |
| `[audit].enabled` | `bool` | `false` | Enables append-only authorization ledger. |
| `[audit].path` | path | optional | JSONL ledger path (`0600`). |
| `[audit].hash_chained` | `bool` | `true` | Chains each record to the previous SHA-256 entry digest. |
| `[audit].log_admissions` / `log_denials` | `bool` | `true` | Records admitted and denied decisions (never raw message bodies). |
| `[principals.<slug>]` | table | — | Declares `id` (UUID), `kind` (`"human"` \| `"bot"`), optional `oidc_issuer` + `oidc_sub`, optional `external` tracker identity bindings (by immutable upstream user ID), and optional `tracker_secrets` (`per_principal` `0600`/Keychain refs). |
| `[circles.<slug>]` | table | — | `members` (principal refs) and/or `includes` (child `circle:<slug>` refs). |
| `[trackers.<alias>]` | table | `{}` | External tracker endpoint (`id` UUID, `kind = "soma" \| "github" \| "gitlab" \| "redmine" \| "plugin"`, target repo/project/command, `auth_kind`, `secret = { keychain \| file }` with **zero** inline plaintext tokens, `poll_active_secs`, `poll_idle_secs`, optional `webhook_secret`). |
| `[[grants.bot]]` | array table | `[]` | `subjects`, `targets`, `tier` (`"observe" \| "chat" \| "act" \| "approve"`). |
| `[[grants.vault]]` | array table | `[]` | `subjects`, `vaults`, `perms` (`read`, `prime`, `write`, `admin`). |
| `[[grants.tracker]]` | array table | `[]` | `subjects`, `trackers` (`tracker:<alias>`), `perms` (`read`, `comment`, `write`, `admin`). |
| `[harnesses]` | table | `{}` | Top-level harness defaults (`default`, `provider`, `providers.<kind>`, `profiles.<name>`). Layer 1 of the 3-layer provider override model (`command`, prepended `args`, key-wise merged `env`). |
| `[profiles.<slug>]` | table | `{}` | Forward-compatible `OOS-24` middle layer (`id`, `display_name`, `harness`, `provider`, `providers.<kind>`). Layer 2 of the 3-layer provider override model. |
| `[bots.<slug>]` | table | — | `id` (UUID), `contact`, `internal_senders` (UUIDs), `tier_ceiling` (max `"act"`), `vaults` map, optional `trackers` ceiling map (max `"write"`), optional `profile`, `harness`, and `provider` (`{ command, args, env }`, Layer 3). Persisted atomically at mode `0600` under `$XDG_CONFIG_HOME/soma/somad.toml` (`ADR-0009`). |
| `[bots.<slug>.policy]` | table | `{}` | `upward`, `lateral`, `downward`, `cross_server`, `approvers`, `ask_before`, optional `max_hops`. |
| `[projects.<slug>.tracker]` | table | optional | Binds project to `use = "tracker:<alias>"`, `write_mode = "write_through" \| "offline_outbox"`, `status_mapping`, `auto_start_on_external_transition = false`, `post_run_summary_comment = false`, optional `private_notes_circles`. Omit for built-in Soma WAL (`kind = "soma"`). |
| `[peers.<alias>]` | table | — | `host_id`, `daemon_name`, `endpoint`, `tls_spki_sha256`, `ed25519_pubkey_sha256`, `enrollment_id`, `grant_revision`. |
| `[[peers.<alias>.inbound_grants]]` | array table | `[]` | `id`, `allowed_callers`, `target_bots`, `allowed_actions`, `max_tier`, `max_hops`, `vault_ceiling` (default `{}`), `tracker_ceiling` (default `{}`, max `"write"`), `expires_at`. |
| `[[peers.<alias>.outbound_grants]]` | array table | `[]` | `id`, `allowed_initiators`, `sending_bots`, `remote_targets`, `allowed_actions`, `max_hops`, `expires_at`. |

### 2.2 `engram.toml` Field-Level Schema

| Table / Key | Type | Default | Description |
| --- | --- | --- | --- |
| `schema_version` | `u32` | *(required)* | Must be `1`. |
| `mode` | `"personal" \| "standard" \| "organization"` | `"personal"` | Mirrors deployment posture. |
| `[server].id` / `name` | UUID / slug | *(required)* | Logical Engram server identity. |
| `[server].listen_unix` / `listen_tcp` | path / `string[]` | — | Unix socket and optional mTLS TCP bind addresses. |
| `[server].tls_cert` / `tls_key` | path | optional | Server TLS 1.3 cert/key. |
| `[server].require_client_mtls_on_tcp` | `bool` | `true` | Mandates client mTLS on TCP listeners. |
| `[audit].enabled` / `decisions_log` / `hash_chained` | bool / path / bool | `false` / — / `true` | Records `decision_id` + `context_hash` without raw `event.text`. |
| `[trust.issuers.<alias>]` | table | *(required for `somad`)* | `host_id`, `ed25519_pubkey_sha256`, `max_assertion_ttl_secs` (`<= 60`). |
| `[vaults.<slug>]` | table | — | `id` (UUID), `kind` (`mounted_dir` \| `workspace_docs` \| `agent_mind` \| `shared_mind`), `path`, `workspace_id`, `read_only`, `indexed`, `max_classification` (`public` \| `internal` \| `confidential` \| `restricted`), `write_policy` (`auto_within_audience` \| `require_approval`), `required_approver_circles`, `allowed_issuers`, `repo_memory_dir`, `publish_gate`. |
| `[grants.tokens.<name>]` | table | `{}` | Optional static token grants for standalone `engramd` (`engram mcp` without `somad`), evaluated by the exact same pre-retrieval index filter. |

### 2.3 Deterministic `mode = "personal"` Compile-Time Expansion

`mode = "personal"` provides zero-friction local ergonomics with **zero runtime backdoors**. At startup, `somad` loads `<state_dir>/owner.json` (`0600`, stable UUIDv7 `owner_id` bound to effective Unix UID) and compiles the config into the exact same canonical policy AST used by `standard` and `organization`:

- `principals.owner = { id = <owner_id>, kind = "human" }`
- `circles.owner = { members = ["human:owner"] }`
- `grants.bot`: `circle:owner -> <all non-internal local bots>` at `tier = "approve"`
- `grants.vault`: `circle:owner -> <all local vaults>` at `perms = ["read", "prime", "write", "admin"]` (still clamped by `read_only = true` in `engramd`)
- `grants.tracker`: `circle:owner -> <all local trackers>` at `perms = ["read", "comment", "write", "admin"]` (still clamped by `CredentialCeiling(t)`)
- Per-bot `vault:mind-<bot_uuid>` (`agent_mind`): `{read, prime, write}` for that bot + `{read, write, admin}` for `circle:owner`

In `mode = "standard"` and `mode = "organization"`, **zero** implicit `grants.bot`, `grants.vault`, or `grants.tracker` entries are synthesized beyond each bot's private `agent_mind`; any omitted edge is **denied**.

### 2.4 Worked Example A — Personal Workstation (`mode = "personal"`)

```toml
# somad.toml (Personal zero-friction default)
schema_version = 1
mode = "personal"

[host]
id = "019412a0-0000-7000-8000-000000000001"
name = "macbook"
key_file = "keys/host.ed25519"
listen_unix = "run/somad.sock"
listen_tcp = []

[defaults]
max_hops = 4
worker_max_depth = 3
workers_per_task = 32

[engram]
socket = "run/engramd.sock"

[bots.chief]
id = "019412a0-0000-7000-8000-000000000010"
contact = "private"
tier_ceiling = "act"
vaults = { "vault:owner-mind" = ["read", "prime"], "vault:notes" = ["read", "prime"], "vault:ws-soma" = ["read", "prime", "write"] }

[bots.chief.policy]
downward = ["bot:coder"]
ask_before = ["git_push", "external_network", "promote_memory"]

[bots.coder]
id = "019412a0-0000-7000-8000-000000000011"
contact = "internal"
internal_senders = ["019412a0-0000-7000-8000-000000000010"]
tier_ceiling = "act"
vaults = { "vault:notes" = ["read"], "vault:ws-soma" = ["read", "prime", "write"] }

[bots.coder.policy]
upward = ["bot:chief"]
```

```toml
# engram.toml (Personal companion config)
schema_version = 1
mode = "personal"

[server]
id = "019412a0-0000-7000-8000-000000000002"
name = "macbook-engram"
listen_unix = "run/engramd.sock"
listen_tcp = []

[trust.issuers.macbook]
host_id = "019412a0-0000-7000-8000-000000000001"
ed25519_pubkey_sha256 = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"
max_assertion_ttl_secs = 60

[vaults.owner-mind]
id = "019412a0-0000-7000-8000-000000000100"
kind = "shared_mind"
write_policy = "require_approval"

[vaults.notes]
id = "019412a0-0000-7000-8000-000000000101"
kind = "mounted_dir"
path = "/Users/owen/Notes"
read_only = true
indexed = true

[vaults.ws-soma]
id = "019412a0-0000-7000-8000-000000000102"
kind = "workspace_docs"
workspace_id = "019412a0-0000-7000-8000-000000000200"
write_policy = "auto_within_audience"
```

### 2.5 Worked Example B — Family Household Stack (`mode = "standard"`)

```toml
# somad.toml (Family NAS with parents/kids Circles and shared household bot)
schema_version = 1
mode = "standard"

[host]
id = "019412b0-0000-7000-8000-000000000001"
name = "home-nas"
key_file = "keys/host.ed25519"
tls_cert = "keys/host.der"
tls_key = "keys/host.pk8"
listen_unix = "run/somad.sock"
listen_tcp = ["100.64.0.10:7443"]
default_device_role = "observer"

[defaults]
max_hops = 3

[principals.owen]
id = "019412b0-0000-7000-8000-000000000010"
kind = "human"

[principals.maya]
id = "019412b0-0000-7000-8000-000000000011"
kind = "human"

[principals.leo]
id = "019412b0-0000-7000-8000-000000000012"
kind = "human"

[circles.owner]
members = ["human:owen"]

[circles.parents]
members = ["human:owen", "human:maya"]

[circles.kids]
members = ["human:leo"]

[circles.family]
includes = ["circle:parents", "circle:kids"]

[[grants.bot]]
subjects = ["circle:parents"]
targets = ["bot:hearth", "bot:tutor"]
tier = "approve"

[[grants.bot]]
subjects = ["circle:kids"]
targets = ["bot:hearth"]
tier = "chat"

[[grants.bot]]
subjects = ["circle:kids"]
targets = ["bot:tutor"]
tier = "act"

[[grants.vault]]
subjects = ["circle:family"]
vaults = ["vault:family-calendar", "vault:recipes"]
perms = ["read", "prime"]

[[grants.vault]]
subjects = ["circle:parents"]
vaults = ["vault:family-calendar", "vault:recipes", "vault:parents-finance"]
perms = ["read", "prime", "write", "admin"]

[[grants.vault]]
subjects = ["circle:kids"]
vaults = ["vault:ws-homework"]
perms = ["read", "prime", "write"]

[bots.hearth]
id = "019412b0-0000-7000-8000-000000000020"
contact = "public"
tier_ceiling = "act"
vaults = { "vault:family-calendar" = ["read", "prime", "write"], "vault:recipes" = ["read", "prime"], "vault:parents-finance" = ["read", "prime"] }

[bots.hearth.policy]
approvers = ["circle:parents"]
ask_before = ["promote_memory", "calendar_external_invite"]

[bots.tutor]
id = "019412b0-0000-7000-8000-000000000021"
contact = "public"
tier_ceiling = "act"
vaults = { "vault:recipes" = ["read"], "vault:ws-homework" = ["read", "prime", "write"] }

[bots.tutor.policy]
approvers = ["circle:parents"]
ask_before = ["promote_memory"]
```

```toml
# engram.toml (Family NAS vaults)
schema_version = 1
mode = "standard"

[server]
id = "019412b0-0000-7000-8000-000000000002"
name = "home-nas-engram"
listen_unix = "run/engramd.sock"

[trust.issuers.home-nas]
host_id = "019412b0-0000-7000-8000-000000000001"
ed25519_pubkey_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
max_assertion_ttl_secs = 60

[vaults.recipes]
id = "019412b0-0000-7000-8000-000000000100"
kind = "mounted_dir"
path = "/srv/family/recipes"
read_only = true
max_classification = "internal"

[vaults.family-calendar]
id = "019412b0-0000-7000-8000-000000000101"
kind = "shared_mind"
max_classification = "internal"
write_policy = "require_approval"
required_approver_circles = ["circle:parents"]

[vaults.parents-finance]
id = "019412b0-0000-7000-8000-000000000102"
kind = "shared_mind"
max_classification = "restricted"
write_policy = "auto_within_audience"
required_approver_circles = ["circle:parents"]

[vaults.ws-homework]
id = "019412b0-0000-7000-8000-000000000103"
kind = "workspace_docs"
workspace_id = "019412b0-0000-7000-8000-000000000200"
max_classification = "internal"
write_policy = "auto_within_audience"
```

### 2.6 Worked Example C — Organization & Federated Topology (`mode = "organization"`)

```toml
# somad.toml (Organization squad topology + attenuated cross-stack peer grants + hash-chained audit)
schema_version = 1
mode = "organization"

[host]
id = "019412c0-0000-7000-8000-000000000001"
name = "core-acme"
key_file = "/etc/soma/keys/host.ed25519"
tls_cert = "/etc/soma/keys/host.der"
tls_key = "/etc/soma/keys/host.pk8"
listen_unix = "/run/soma/somad.sock"
listen_tcp = ["10.20.0.10:7443"]
listen_peer = ["10.20.0.10:7444"]

[defaults]
max_hops = 4
require_grant_expiry_for_peers = true

[audit]
enabled = true
path = "/var/log/soma/authz-ledger.jsonl"
hash_chained = true
log_admissions = true
log_denials = true

[principals.dana]
id = "019412c0-0000-7000-8000-000000000010"
kind = "human"
oidc_issuer = "https://idp.acme.example"
oidc_sub = "user_dana_9921"

[principals.sam]
id = "019412c0-0000-7000-8000-000000000011"
kind = "human"
oidc_issuer = "https://idp.acme.example"
oidc_sub = "contractor_sam_104"

[circles.team-platform]
members = ["human:dana"]

[circles.external-contractors]
members = ["human:sam"]

[circles.squad-payments]
members = ["bot:lead", "bot:builder", "bot:reviewer"]

[circles.org-eng]
includes = ["circle:team-platform", "circle:external-contractors"]

[[grants.bot]]
subjects = ["circle:team-platform"]
targets = ["circle:squad-payments"]
tier = "approve"

[[grants.bot]]
subjects = ["circle:external-contractors"]
targets = ["bot:lead"]
tier = "act"

[[grants.vault]]
subjects = ["circle:org-eng"]
vaults = ["vault:eng-handbook"]
perms = ["read", "prime"]

[[grants.vault]]
subjects = ["circle:team-platform"]
vaults = ["vault:ws-payments", "vault:payments-project-mind"]
perms = ["read", "prime", "write", "admin"]

[[grants.vault]]
subjects = ["circle:external-contractors"]
vaults = ["vault:ws-payments"]
perms = ["read", "prime"]

[bots.lead]
id = "019412c0-0000-7000-8000-000000000020"
contact = "public"
tier_ceiling = "act"
vaults = { "vault:eng-handbook" = ["read", "prime"], "vault:ws-payments" = ["read", "prime", "write"], "vault:payments-project-mind" = ["read", "prime", "write"] }

[bots.lead.policy]
downward = ["bot:builder", "bot:reviewer"]
cross_server = ["bot:sec-scanner@sec-acme"]
approvers = ["circle:team-platform"]
ask_before = ["promote_memory", "publish_project_memory", "cross_server_handoff"]

[bots.builder]
id = "019412c0-0000-7000-8000-000000000021"
contact = "private"
tier_ceiling = "act"
vaults = { "vault:eng-handbook" = ["read", "prime"], "vault:ws-payments" = ["read", "prime", "write"] }

[bots.builder.policy]
upward = ["bot:lead"]
lateral = ["bot:reviewer"]
approvers = ["circle:team-platform"]

[bots.reviewer]
id = "019412c0-0000-7000-8000-000000000022"
contact = "internal"
internal_senders = ["019412c0-0000-7000-8000-000000000020", "019412c0-0000-7000-8000-000000000021"]
tier_ceiling = "act"
vaults = { "vault:eng-handbook" = ["read", "prime"], "vault:ws-payments" = ["read", "prime"] }

[bots.reviewer.policy]
upward = ["bot:lead"]
lateral = ["bot:builder"]

[peers.sec-acme]
host_id = "019412d0-0000-7000-8000-000000000001"
daemon_name = "sec-acme"
endpoint = "sec.acme.internal:7444"
tls_spki_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ed25519_pubkey_sha256 = "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3"
enrollment_id = "019412c0-0000-7000-8000-000000000900"
grant_revision = 3

[[peers.sec-acme.inbound_grants]]
id = "019412c0-0000-7000-8000-000000000901"
allowed_callers = [
  { kind = "human", id = "019412d0-0000-7000-8000-000000000010", address = "alex@sec-acme" },
  { kind = "bot", id = "019412d0-0000-7000-8000-000000000020", address = "sec-triage@sec-acme" },
]
target_bots = ["bot:lead"]
allowed_actions = ["hand_off", "message"]
max_tier = "act"
max_hops = 2
vault_ceiling = { "vault:eng-handbook" = ["read"] }
expires_at = 2027-03-31T00:00:00Z

[[peers.sec-acme.outbound_grants]]
id = "019412c0-0000-7000-8000-000000000902"
allowed_initiators = ["circle:team-platform"]
sending_bots = ["bot:lead"]
remote_targets = [
  { id = "019412d0-0000-7000-8000-000000000025", address = "sec-scanner@sec-acme" },
]
allowed_actions = ["hand_off", "accept_result"]
max_hops = 2
expires_at = 2027-03-31T00:00:00Z
```

```toml
# engram.toml (Organization remote/local mTLS memory & dual-scope document vaults)
schema_version = 1
mode = "organization"

[server]
id = "019412c0-0000-7000-8000-000000000002"
name = "core-acme-engram"
listen_unix = "/run/soma/engramd.sock"
listen_tcp = ["10.20.0.11:7445"]
tls_cert = "/etc/soma/keys/engram.der"
tls_key = "/etc/soma/keys/engram.pk8"
require_client_mtls_on_tcp = true

[audit]
enabled = true
decisions_log = "/var/log/soma/engram-decisions.jsonl"
hash_chained = true

[trust.issuers.core-acme]
host_id = "019412c0-0000-7000-8000-000000000001"
ed25519_pubkey_sha256 = "5feceb66ffc86f38d952786c6d696c79c2dbc239dd4e91b46729d73a27fb57e9"
max_assertion_ttl_secs = 30

[vaults.eng-handbook]
id = "019412c0-0000-7000-8000-000000000100"
kind = "mounted_dir"
path = "/srv/docs/eng-handbook"
read_only = true
indexed = true
max_classification = "internal"
allowed_issuers = ["019412c0-0000-7000-8000-000000000001"]

[vaults.ws-payments]
id = "019412c0-0000-7000-8000-000000000101"
kind = "workspace_docs"
workspace_id = "019412c0-0000-7000-8000-000000000200"
max_classification = "confidential"
write_policy = "auto_within_audience"
allowed_issuers = ["019412c0-0000-7000-8000-000000000001"]

[vaults.payments-project-mind]
id = "019412c0-0000-7000-8000-000000000102"
kind = "shared_mind"
repo_memory_dir = ".memory"
publish_gate = "pull_request_and_approval"
max_classification = "internal"
write_policy = "require_approval"
required_approver_circles = ["circle:team-platform"]
allowed_issuers = ["019412c0-0000-7000-8000-000000000001"]
```

### 2.7 Declarative External Tracker Bindings (GitHub, GitLab, Redmine, Stdio Plugins)

```toml
# somad.toml excerpt — external tracker endpoints, immutable principal mappings, and OBO grants (ADR-0010)
[principals.dana.external]
github_id = 4819201
github_login = "dana-acme"
gitlab_id = 90314
gitlab_username = "dana"
redmine_id = 14

[trackers.soma-gh]
id = "019412c0-0000-7000-8000-000000000301"
kind = "github"
repo = "odonckers/soma"
auth_kind = "github_app"
app_id = 104928
installation_id = 5529104
secret = { keychain = "sh.soma.tracker/soma-gh-app-key" }
poll_active_secs = 20
poll_idle_secs = 180

[trackers.core-gitlab]
id = "019412c0-0000-7000-8000-000000000302"
kind = "gitlab"
base_url = "https://gitlab.acme.example"
project_path = "platform/core"
auth_kind = "project_access_token"
secret = { file = "secrets/gitlab-core.token" }
webhook_secret = { file = "secrets/gitlab-core.webhook" }
poll_active_secs = 20
poll_idle_secs = 180

[trackers.ops-redmine]
id = "019412c0-0000-7000-8000-000000000303"
kind = "redmine"
base_url = "https://redmine.acme.internal"
project_identifier = "infra-ops"
auth_kind = "api_key"
secret = { file = "secrets/redmine-ops.key" }

[trackers.linear-plugin]
id = "019412c0-0000-7000-8000-000000000304"
kind = "plugin"
command = "/usr/local/bin/soma-tracker-linear"
args = ["--team", "ENG"]
auth_kind = "bearer_token"
secret = { keychain = "sh.soma.tracker/linear-eng" }

[[grants.tracker]]
subjects = ["circle:team-platform"]
trackers = ["tracker:soma-gh", "tracker:core-gitlab", "tracker:ops-redmine", "tracker:linear-plugin"]
perms = ["read", "comment", "write", "admin"]

[[grants.tracker]]
subjects = ["circle:external-contractors"]
trackers = ["tracker:core-gitlab"]
perms = ["read", "comment"]

[bots.kit]
id = "019412c0-0000-7000-8000-000000000025"
contact = "private"
tier_ceiling = "act"
trackers = { "tracker:soma-gh" = ["read", "comment", "write"], "tracker:core-gitlab" = ["read", "comment", "write"] }

[projects.core-platform]
workspace = "acme"
key_prefix = "GL"
name = "Core Platform"
execution_mode = "worktree"

[projects.core-platform.tracker]
use = "tracker:core-gitlab"
write_mode = "write_through"
status_mapping = "scoped_labels"
auto_start_on_external_transition = false
post_run_summary_comment = false
private_notes_circles = ["circle:team-platform"]
```

---

## 3. OBO Effective-Scope Evaluation, Hop Limits, & `engramd` Enforcement

### 3.1 Authoritative `AuthContext` vs. Display `Origin`

Every invocation, queued task, and cross-host hop carries an immutable, server-constructed `AuthContext`:

- `actor: Principal` — the executing bot.
- `delegators: Vec<Principal>` — the full, untruncated chain `[d_0, d_1, ..., d_{k-1}]`, where `d_0` is the originating `human` (or pre-authorized schedule owner verified live at fire time) and `d_1..d_{k-1}` are intermediate bots.
- `channel_viewers: BTreeSet<PrincipalId>` — server-resolved live membership of the channel or thread (`Priming M2`). For multi-human `SessionKind::GroupRoom` sessions ([group-chat-pairing.md](group-chat-pairing.md) §1.3, `ADR-0013`), `channel_viewers` MUST equal the full non-revoked human room roster $V(R) = M_{\text{humans}}(R)$ (plus any active read-only `Observer` subscribers $O_{\text{live}}(R)$)—never `{caller}` alone and never online-only sockets.
- `workspace_id: Option<WorkspaceId>` — active workspace context, if any.
- `peer_ceiling: Option<PeerCeiling>` — inbound peer grant ceiling on cross-host turns.
- `hops: u8` — monotonically increasing bot-to-bot hop count.
- `policy_generation: u64` — durable, strictly monotonically increasing per-issuer policy epoch (starts at `1`; persisted with `fsync` before use and incremented on startup and on every policy/grant mutation, never reused across restarts).

**Rule:** Never derive authorization from `Origin.on_behalf_of`, which loop-closes at 16 display entries. `AuthContext` never truncates or collapses hops.

### 3.2 Monotonic Effective-Scope Lattice Equations

#### Bot-Action Effective Tier

```text
EffectiveTier(A, D, V, target) = min(
    A.tier_ceiling,
    min_{d in D} GrantTier(d, target),
    min_{u in V} GrantTier(u, target),
    PeerMaxTier(G_peer)
)
```

where `PeerMaxTier <= act` (never `approve`) and an empty or unknown `V` evaluates to `none` (fail closed). Actions requiring `approve` when `EffectiveTier == act` and listed in `ask_before` transition to `HeldForApproval`, bound to `(AuthContext, payload_sha256, policy_generation)` (and `bound_roster_revision` inside multi-human group rooms per [group-chat-pairing.md](group-chat-pairing.md) §4.4). Approval requests are single-flight and idempotent, matching the UI approval contract in [soma-clients.md](../design/soma-clients.md).

#### Vault Effective Permissions (`actor ∩ delegator ∩ viewers ∩ workspace ∩ peer`)

```text
EffVaultPerms(v) = Norm(
    Grants(A)[v]
    ∩ ⋂_{d in D} Grants(d)[v]
    ∩ ⋂_{u in V} Grants(u)[v]
    ∩ WsCeiling(W, v)
    ∩ PeerCeiling(G_peer, v)
    ∩ ProfileVaultCeiling(P, v)
    ∩ LocalVaultCeiling(v)
)
```

*Note ([ADR-0012](../adr/0012-profiles-spaces-and-bot-configurable-layout.md), [profiles-spaces.md](profiles-spaces.md)):* `ProfileVaultCeiling(P, v)` monotonically narrows access to Vaults, recall, and context inside active Profile `P`. Space membership grants zero permissions.

where `Norm(P)` enforces:

1. `prime ∈ P => read ∈ P` (strips `prime` when `read` is absent).
2. `v.read_only => P ⊆ {read, prime}`.

#### External Tracker Effective Permissions (`INV-TRACKER-OBO`)

At policy compilation (`CompiledPolicy`), each granted `TrackerPerm` set is upward-closed under implication (`admin -> {read, comment, write, admin}` for `human` grants; `write -> {read, comment, write}`; `comment -> {read, comment}`; `[bots.<slug>].trackers` ceilings forbid `admin`). On every query, subscription, sync, or mutation touching project `P` bound to `t = tracker:<alias>`:

```text
EffTrackerPerms(t) = NormTracker(
    Grants(A)[t]
    ∩ ⋂_{d in D} Grants(d)[t]
    ∩ ⋂_{u in V} Grants(u)[t]
    ∩ WsTrackerCeiling(W, t)
    ∩ PeerTrackerCeiling(G_peer, t)
    ∩ CredentialCeiling(t)
)
```

where:

1. Empty or unknown `V` evaluates `EffTrackerPerms(t) = ∅` (fail closed).
2. `WsTrackerCeiling(W, t)` admits `{read, comment, write, admin}` iff `W == Some(P.workspace_id)`, and `∅` otherwise (`ErrorCode::NotFound` across workspaces).
3. `PeerTrackerCeiling(G_peer, t)` reads `inbound_grant.tracker_ceiling[t]` (defaulting to `∅` across `PeerTls` when omitted and stripping `admin`).
4. `CredentialCeiling(t)` clamps to the configured credential's maximum capability (e.g., `{read}` for read-only tokens, or `∅` in `per_principal` mode when the originating human principal has no configured `tracker_secrets[t]`).
5. `NormTracker(P)` strips `admin` whenever `A.kind != Human` or `G_peer.is_some()`, and enforces `write ∈ P => comment ∈ P => read ∈ P`. Furthermore, any **bot** turn (`A.kind == Bot`) performing an outbound tracker mutation (`comment` or `write`) MUST also satisfy `EffectiveTier(A, D, V, A) >= act` (plus human `ApprovalAttestation` when `"tracker_comment"` or `"tracker_write"` is listed in `A.policy.ask_before`). If `EffTrackerPerms(t)` lacks the required permission, `somad` MUST reject the request (`NotFound` when `read` is absent, `Forbidden` otherwise) **before** loading any secret or opening an upstream connection.

### 3.3 Family Worked Evaluation Proof Table

Using Worked Example B ([Section 2.5](#25-worked-example-b--family-household-stack-mode--standard)):

| Invocation Path | Channel Viewers (`V`) | `EffectiveTier` (on `hearth`) | `Grants(actor)[parents-finance]` | Delegator / Viewer Grants | `EffVaultPerms(parents-finance)` | Security Property |
| --- | --- | --- | --- | --- | --- | --- |
| `leo -> bot:hearth` (1:1) | `{leo}` | `min(act, chat, chat) = chat` | `{read, prime}` | `leo: ∅` | `∅` | Confused-deputy blocked (tier + vault) |
| `maya -> bot:hearth` (1:1) | `{maya}` | `min(act, approve, approve) = act` | `{read, prime}` | `maya: {r, p, w, a}` | `{read, prime}` | Authorized parent recall |
| `maya -> bot:hearth` (family channel) | `{maya, leo}` | `min(act, approve, chat) = chat` | `{read, prime}` | `maya: {r, p, w, a}`, `leo: ∅` | `∅` | Group-channel tier & priming leak blocked |

#### Multi-Hop Intermediate Delegator Proof (Permitted Test Route)

In Worked Example B, `bot:tutor` has neither a `downward` edge nor a bot grant to `bot:hearth` by default, so that route is denied at routing/tier evaluation. To prove that intermediate delegator attenuation executes **independently at the vault layer**, add both of the following test-only overrides in **both** cases below:

- `bot:tutor.policy.downward = ["bot:hearth"]`
- `[[grants.bot]]` with `subjects = ["bot:tutor"]`, `targets = ["bot:hearth"]`, `tier = "act"`

With `maya` holding `approve` on both `bot:tutor` and `bot:hearth`, `EffectiveTier` evaluates to `min(act, approve, act, approve) = act` in both rows, guaranteeing execution reaches `engramd`:

| Test Case (`maya -> bot:tutor -> bot:hearth`, `V = {maya}`) | `EffectiveTier` | `bot:tutor` Vault Grant on `parents-finance` | `EffVaultPerms(parents-finance)` | Security Property |
| --- | --- | --- | --- | --- |
| Positive control | `act` | `{read, prime}` | `{read, prime}` | Route and tier pass; `engramd` admits recall |
| Intermediate grant withheld | `act` | `∅` | `∅` | Multi-hop privilege laundering blocked at vault layer |

### 3.4 Hop-Limit & Worker-Depth Invariants

- A direct human trigger starts a turn at `hops = 0`. Its first bot-to-bot edge (`message_bot`, `hand_off_task`, `escalate`) carries `hops = 1`. Any turn woken by step `n` emits outbound bot-to-bot steps at `n + 1`.
- Sub-workers (`start_worker`) and worker completions inherit parent `hops = n` **without reset**, and enforce `worker_depth <= worker_max_depth` (`3`) and `workers_per_task <= 32`.
- Open handoff chains forbid principal cycles (`target_bot` must not appear in active handoff ancestors).
- Cross-host `PeerTls` frames require `hops == sending_bots.len() >= 1` and bilateral enforcement of `hops <= min(host.max_hops, bot.max_hops, peer_grant.max_hops)`.
- Unrecoverable provenance on crash recovery sets `hops = u8::MAX` (fail closed).

### 3.5 `engramd` Pre-Retrieval Index-Level Enforcement Contract

On every `engram-client` request, `somad` transmits an Ed25519-signed `ScopeAssertion`:

| Field | Type | Purpose |
| --- | --- | --- |
| `assertion_id` | UUID | Unique assertion identifier for replay/audit correlation. |
| `issuer_host_id` | `HostId` | Must match a configured `[trust.issuers.<alias>].host_id` and `vault.allowed_issuers`. |
| `turn_id` | UUID | Binds assertion to the executing turn. |
| `actor` / `delegators` | `Principal` / `Vec<Principal>` | Full OBO chain. |
| `channel_viewers` | `BTreeSet<PrincipalId>` | Live authenticated viewers (`V`). |
| `workspace_id` | `Option<WorkspaceId>` | Required for `workspace_docs` access. |
| `vault_grants` | `Map<VaultId, Set<VaultPerm>>` | `somad`-computed attenuated vault permissions. |
| `max_classification` | enum | `public` \| `internal` \| `confidential` \| `restricted`. |
| `policy_generation` | `u64` | Strictly monotonically increasing per-issuer epoch. Must be `>= engramd`'s durably persisted `min_policy_generation` floor for `issuer_host_id`. If `engramd` cannot establish issuer freshness after a restart or missed heartbeat beyond `max_assertion_ttl_secs`, it fails closed (`ErrorCode::Unavailable`). |
| `issued_at` / `expires_at` | UTC timestamp | `expires_at - issued_at <= max_assertion_ttl_secs` (`<= 60s`). |
| `approval` | `Option<ApprovalAttestation>` | Required for `HeldForPromotionApproval` writes (`payload_sha256`-bound). |
| `ed25519_sig` | bytes | Signature over canonical assertion encoding. |

#### 4-Stage Pre-Scoring Index Predicate (`admit_record`)

1. **Partition prune (`O(1)` per vault):** Skip Vault `v`'s `.idx` postings entirely unless required `VaultPerm` (`{read}` or `{read, prime}`) `⊆ EffVaultPerms(v)`.
2. **Posting-scan audience subset check:** Skip record `r` unless `r.status == Active` and (`r.audience == VaultDefault` or (`!V.is_empty()` and `V ⊆ r.audience_principals`)). Empty or unknown channel viewers admit only `classification == public` records.
3. **Live `source_refs` & classification check:** Require `r.classification <= effective_max_classification` and live `read` admission on every `(vault_id, record_id)` in `r.source_refs`. Revoking access to a source document or episode immediately hides derived summaries on the very next query.
4. **Zero post-filter & indistinguishable refusal (`Priming M1–M3, M7, M9`):** Only admitted records enter BM25/cue scoring, top-`k` ranking, and Priming token-budget packing. `left_out` counts **only** admitted records dropped for budget. Missing and unauthorized IDs return identical `ErrorCode::NotFound`. The decision audit log records `decision_id` and `context_hash` without raw `event.text`. For **Terminology & Lightweight Ontology** (`terminology.md` §3.1–§3.3), `admit_record` MUST execute strictly before `glossary_tier` precedence ranking, `shadowed` assembly, or bilateral endpoint-and-edge graph admission (`admit_ontology_edge` over $V_{\text{eff}}$, checking each endpoint against its own owning Vault's `max_classification`), and every primed 1-hop neighbor MUST fold its `audience` and `integrity_tier` into turn taint attenuation.

### 3.6 Cross-Stack OBO Priming & Promotion Sequence

```mermaid
sequenceDiagram
  autonumber
  actor H as Local Human (dana)
  participant SA as somad (core-acme)
  participant EA as engramd (core-acme)
  participant HN as External Harness
  participant SB as somad (sec-acme)

  H->>SA: Prompt bot:lead (1:1, ws-payments)
  SA->>SA: Build AuthContext (hops=0, V={dana}) & compute EffVaultPerms
  SA->>EA: PrimeRequest + ScopeAssertion (Ed25519, TTL <= 30s)
  EA->>EA: Verify sig/gen/TTL, intersect LocalVaultCeiling
  EA->>EA: 4-stage admit_record inside .idx posting scan
  EA-->>SA: Admitted <memories> + mind/mind_name tags
  SA->>HN: Start turn with inert <memories> + sbt_ token
  HN-->>SA: Propose remember() to vault:payments-project-mind
  SA->>SA: Detect widening / write_policy=require_approval
  SA->>H: Single-flight ApprovalRequest (diff, audience delta)
  H-->>SA: Approve (human-only gate)
  SA->>EA: WriteRequest + ApprovalAttestation (payload_sha256)
  EA->>EA: Verify attestation & persist declassified_by
  HN-->>SA: Propose cross_server hand_off -> sec-scanner@sec-acme
  SA->>H: Single-flight ApprovalRequest (gate="cross_server_handoff", new payload_sha256)
  Note over SA,H: Prior promote_memory approval is payload-bound and cannot be reused
  alt Approved (human-only gate)
    H-->>SA: Approve cross_server_handoff
    SA->>SB: PeerTls mTLS + bilateral outbound/inbound grant check (hops=1)
    SB-->>SA: Atomic receipt (UUIDv5 dedup)
  else Denied or timed out
    H-->>SA: Deny
    SA-->>HN: ErrorCode::Forbidden (zero outbound peer frame sent)
  end
```

---

## 4. Write-Back Tainting, Consolidation Confinement, & Promotion Gates

### 4.1 Monotonic Turn Taint State (`TaintLabel`)

Each turn maintains a monotonic taint label `(conf_audience, integrity_tier, sensitive_tags)`:

- **`conf_audience` (`A_turn`):** Starts at the authenticated channel viewers `A_chan` and narrows on every read, primed, or tool-fetched record: `A_turn' = A_turn ∩ Audience(r)`.
- **`integrity_tier`:** Starts at trigger trust (`T1_VerifiedHuman` for an authenticated human, `T4_UntrustedExternal` for an unverified webhook or guest proposal) and joins toward the minimum trust across inputs:

```text
T0_Operator > T1_VerifiedHuman > T2_Agent > T3_ToolOrDoc > T4_UntrustedExternal
```

- **`sensitive_tags`:** Monotonically accumulates `peer_tainted`, `secret_candidate`, and `restricted_source`.

### 4.2 Default Narrowest-Scope Auto-Capture & Hard Refusals

Automatic post-turn `remember` (`episode`) writes **only** to the executing `actor`'s private `vault:mind-<bot_uuid>`, with `audience = Principals(A_turn)` bound from server state (never model arguments) and `source_trust = integrity_tier`.

Hard refusals (`ErrorCode::Forbidden`):

- **`peer_tainted` turns** cannot auto-write to general local minds ([peer.md](../legacy/botd/specs/peer.md)).
- **Secret / credential scanner:** Deterministically rejects high-entropy credentials (`sdt_`, `sbt_`, `spt_`, PEM keys, bearer/API keys) before disk write without echoing secret bytes to logs.
- **Untrusted external promotion block:** `T4_UntrustedExternal` inputs land only as `status = "candidate"` and are **never** eligible for promotion into `skill`, `trait`, or `adaptation` without explicit human approval (blocks persistent prompt-injection skill poisoning).

### 4.3 Per-Audience Consolidation ("Dreaming") Invariant

Background consolidation (`dream`, see [architecture.md](../legacy/memd/architecture.md)) partitions episodes strictly by `(vault_id, audience_hash)`. Episodes are never merged across vaults or distinct audiences. Consolidated `belief`, `narrative`, and `schema` records store `derived_from` and inherit the lattice join `⊔ label(e_i)` of their inputs.

### 4.4 Shared-Vault Promotion & Declassification Gate

Promoting or writing from `vault_a` to `vault_b` evaluates the rules below **strictly top-to-bottom (first match wins)** so mandatory gates always take precedence over `auto_within_audience`:

| Order | Outcome | Condition | Behavior |
| --- | --- | --- | --- |
| 1 | **Hard refusal (`ErrorCode::Forbidden`)** | `VaultPerm::Write ∉ EffVaultPerms(vault_b)`, `vault_b.read_only == true`, `peer_tainted == true`, or secret scanner match. | Rejected immediately; no write or approval prompt. |
| 2 | **Mandatory approval gate (`HeldForPromotionApproval`)** | Any of: `vault_b.publish_gate == "pull_request_and_approval"` (repo `.memory/`), `vault_b.write_policy == "require_approval"`, `Readers(vault_b) ⊄ A_turn` (audience widening / declassification), `subject_ids` names a human outside `A_turn`, or `integrity_tier < T2_Agent` (e.g., `T3_ToolOrDoc`, `T4_UntrustedExternal`). | Enqueues single-flight `ApprovalRequest` (`gate = "promote_memory"` or `"publish_project_memory"`) showing exact Markdown diff, source vs. target audience delta (newly exposed Circles), `subject_ids`, and `integrity_tier`. |
| 3 | **Auto-admit** | Rules 1 and 2 did not match **and** `vault_b.write_policy == "auto_within_audience"`, `Readers(vault_b) ⊆ A_turn`, `integrity_tier >= T2_Agent`, `!peer_tainted`, and no outside `subject_ids`. | Written directly to `vault_b` with joined taint label and `derived_from`. |
| 4 | **Default fallback (`HeldForPromotionApproval`)** | Any remaining combination (fail safe). | Held for human review using the same single-flight approval gate as Rule 2; never auto-admitted. |

Sign-off must be given by a local `human` holding `read` on `vault_a` and `write` on `vault_b` who satisfies **both** the initiating bot's `approvers` Circle **and** `vault_b.required_approver_circles` (when configured). Upon approval, `somad` attaches `ApprovalAttestation` (`payload_sha256`-bound), and `engramd` records `declassified_by = { principal_id, approval_id, approved_at, reason }` (omitting private back-pointers into `vault_a`). Terminology & ontology writes (`upsert_term`, [terminology.md](terminology.md) §5.6) apply this same human-approval gate whenever `integrity_tier < T2_Agent` (including `T4_UntrustedExternal`, even in `mode = "personal"`) and bind `concept_kind`, `broader`, `relations`, and `properties` into `payload_sha256` and secret scanning because definitions and 1-hop edges auto-inject into early-turn prompts.

### 4.5 External Tracker Secret Hygiene, Env Scrubbing, & Log Redaction (`INV-TRACKER-SECRET-HYGIENE`)

External tracker credentials (GitHub App installation keys, GitHub PATs, GitLab PATs / Project Access Tokens / OAuth tokens, Redmine API keys, and third-party plugin tokens) obey four mandatory confinement rules ([ADR-0010](../adr/0010-interoperable-task-backends.md)):

1. **Zero Inline Secrets in TOML & `0600` / Keychain Loading:**
   - `somad.toml` (`deny_unknown_fields`) MUST accept only `secret = { keychain = "<service>/<account>" }` or `secret = { file = "<path>" }` (and matching `webhook_secret` references)—never raw inline token strings.
   - Secret files MUST be opened with `O_NOFOLLOW`, verified as regular files owned by the daemon's effective UID, and rejected fail-closed if group/other permission bits are non-zero (`(st_mode & 0o077) != 0`, requiring `0600` or `0400`).
   - Supports `credential_mode = "service_obo"` (default: e.g., GitHub App private key minting short-lived single-repo `ghs_` tokens in memory, GitLab Project Access Token, or Redmine API key / `X-Redmine-Switch-User`) and `credential_mode = "per_principal"` (`[principals.<slug>.tracker_secrets]`, where `somad` possesses zero shared write credential for unmapped users).
2. **Child Coding-Harness Environment Scrubbing:**
   - `build_harness_command` (`crates/somad/src/harness/mod.rs`) calls `env_clear()` and MUST NOT export `GITHUB_TOKEN`, `GH_TOKEN`, `GITLAB_TOKEN`, `GLAB_TOKEN`, `REDMINE_API_KEY`, or any loaded tracker credential into child coding-harness environments. Harnesses interact with issues solely over `LocalUnixScoped` Synapse sockets mediated by `EffTrackerPerms`.
3. **Stdin-Only Plugin Credential Delivery:**
   - Stage 2 `StdioTrackerProvider` child processes MUST spawned via direct `argv` (never `sh -c`) with `env_clear()` and MUST receive their scoped credential exclusively inside the initial `describe` frame on `stdin` ([synapse.md](../protocol/synapse.md) §8.3)—never via CLI `argv` flags or global environment variables.
4. **Deterministic Prefix & Dynamic-Value Redaction:**
   - `redact_secrets` (`crates/somad/src/harness/mod.rs`) MUST scrub known tracker token prefixes (`ghp_`, `ghs_`, `gho_`, `ghu_`, `github_pat_`, `glpat-`, `gloas-`, `gldt-`, alongside existing `sdt_`, `sbt_`, `spt_`, `sk-ant-`, `sk-`) **and** exact in-memory loaded tracker secret values before writing any run log line, plugin `stderr` diagnostic, `TrackerHealth.diagnostic`, WAL event, or Synapse error frame.

### 4.6 Inbound External Tracker `T4_UntrustedExternal` Quarantine (`INV-TRACKER-UNTRUSTED-TAINT`)

External issue trackers—especially public or multi-org GitHub and GitLab repositories—accept issues, comments, and edits from arbitrary external accounts. To block prompt-injection auto-execution, account-rename squatting, and shared-mind poisoning:

1. **Immutable External Identity Resolution:**
   - Inbound external authors MUST be matched against `[principals.<slug>.external]` strictly by **immutable upstream account identifier** (e.g., numeric `github_id`, numeric `gitlab_id`, numeric `redmine_id`, or verified plugin `immutable_user_id`), never by mutable login handle, display name, or unverified email string alone.
2. **Mandatory `T4_UntrustedExternal` Tagging:**
   - Any inbound issue, description edit, comment, or status/label change authored by an unmapped upstream account—or by a mapped local principal who does not currently hold `TrackerPerm::Write` on that tracker—MUST be stamped `IntegrityTier::T4UntrustedExternal` (`T4_UntrustedExternal`, wire `"t4_untrusted_external"`).
3. **Zero Auto-Dispatch & Zero Approval Satisfaction:**
   - Records or transitions stamped `T4_UntrustedExternal` MUST NEVER auto-start an agent run (`starts_run_on_enter`, `@bot` mentions, or wakeups; `auto_start_on_external_transition` defaults to `false`, and even when opted in to `true` for trusted internal trackers, `T4_UntrustedExternal` events are hard-blocked from starting runs) and MUST NEVER satisfy `BotCapTier::Approve` or `ApprovalAttestation` (`INV-AUTH-02`).
4. **Confidential Note Audience Clamping & Turn Taint Propagation:**
   - Inbound confidential comments (`GitLab` `internal = true`, `Redmine` `private_notes = true`) carry `restricted_source = true` and restrict `conf_audience` to principals holding `TrackerPerm::Write` (or `private_notes_circles`).
   - Whenever an authorized local human subsequently starts or resumes a bot turn on an issue whose projected title, description, or visible comment history contains any `T4_UntrustedExternal` record, `somad` MUST fold that record into the turn's `TaintLabel` via `TaintLabel::observe_input` **before** priming or harness execution, lowering `integrity_tier` to `T4_UntrustedExternal` so Engram's Section 4.2 / 4.4 gates block unapproved promotion into `skill`, `trait`, or shared Vaults.

---

## 5. Cross-Stack Federation & Scoped Peer Grants

### 5.1 Out-of-Band Enrollment & Pairwise `PeerTls` Handshake

- `soma peer enroll` exchanges pinned `(HostId, DaemonName, tls_spki_sha256, ed25519_pubkey_sha256)` plus a one-time 32-byte credential (`spt_<64-hex>`, stored only as SHA-256 digest in the `0600` registry). New enrollments start at `grant_revision = 1` with **zero grants**.
- Transport uses TLS 1.3 with mandatory mTLS leaf SPKI pin verification, ALPN `synapse-peer/1`, `0-RTT` disabled, a `10s` handshake deadline, and an Ed25519 transcript signature over RFC 9266 `EXPORTER-Channel-Binding` plus the `spt_` digest proof before granting `ConnectionRole::Peer`.

### 5.2 Bilateral Attenuated Peer Grants

Every cross-stack message or handoff must satisfy **both** sender `outbound_grants` and receiver `inbound_grants`:

1. Exact pinned `(HostId, PrincipalKind, Uuid)` caller and target match (no wildcards; `contact = "internal"` bots excluded).
2. Action present in `allowed_actions` (`message`, `hand_off`, `escalate`, `accept_result`). Local execution (`start_worker`, `return_result`) is authorized separately on the receiver.
3. `max_tier <= act`, `1 <= hops <= max_hops`, and `now < expires_at` (exclusive UTC deadline; mandatory in `mode = "organization"`).
4. `vault_ceiling` defaults to `{}` (zero local vault access unless explicitly enumerated per vault) and `tracker_ceiling` defaults to `{}` (zero local external tracker access unless explicitly enumerated per tracker, capped at `"write"`).

The receiver commits the task and deduplication receipt atomically under `UUIDv5(sender_host_id, sender_command_id)`, re-verifying `(enrollment_id, grant_revision, policy_generation, now)` under the store writer lock and again before emitting the acceptance receipt. Peer-tainted threads are withheld from ordinary non-operator subscribers ([peer.md](../legacy/botd/specs/peer.md)).

### 5.3 Immediate Revocation & Fail-Closed Persistence

Grant edits increment `grant_revision` monotonically. `soma peer revoke` deletes the enrollment—re-enrollment mints a **new `enrollment_id`** at `grant_revision = 1` with empty grants so prior receipts and sessions never revive—and increments the durable per-issuer `policy_generation: u64` epoch (`fsync`ed before notifying peers or `engramd`). On startup after any restart, `somad` loads its last persisted `policy_generation` and increments it by `1`, and `engramd` persists its `min_policy_generation` floor per issuer so delayed invalidation messages or independent daemon restarts never admit stale assertions within their TTL.

Live tear-down sequence (in exact order):

1. `fsync` the updated registry file (including the incremented `policy_generation` and a durable `pending_invalidation = true` marker) and its parent directory.
2. Close active `PeerTls` sockets bound to that `enrollment_id`.
3. Emit `ResyncFrame { reason: VisibilityRevoked }` on affected client streams.
4. Cancel queued/staged unstarted peer turns prior to priming or harness launch.
5. Push `InvalidatePolicyGeneration { issuer, min_generation }` to `engramd` and wait for `engramd` to **durably persist (`fsync`)** the new `min_policy_generation` floor, drop cached `ScopeAssertion`s, and return an acknowledgment.
6. Clear `pending_invalidation` with `fsync` on `somad` and **only then** acknowledge the revocation as complete.

**Commit-Point & Freshness Rule:** A revocation is **not** considered complete until step 5 is durably acknowledged by `engramd`. If step 5 fails, times out, or is delayed, `somad` does not acknowledge completion, refuses to mint new `ScopeAssertion`s for affected turns, and replays `InvalidatePolicyGeneration` on startup before resuming dispatch if a restart occurs between step 1 and step 6. Independently, `engramd` fails closed (`ErrorCode::Unavailable`) when it cannot establish issuer epoch freshness (e.g., after a restart or missed issuer heartbeat beyond `max_assertion_ttl_secs`), preventing in-flight assertions from an older epoch from slipping through during delayed delivery.

**Uncertain Persistence Rule:** If file write or directory `fsync` fails during revocation or policy narrowing, `somad` immediately marks the peer subsystem offline in memory, drops all peer connections, and refuses new peer handshakes until verified on reopen.

---

## 6. Threat Model & `.ael/` Invariants

### 6.1 Threat Matrix (`T1` – `T8`)

| ID | Threat | Attack Vector | Mitigation | Invariants |
| --- | --- | --- | --- | --- |
| `T1` | Confused-deputy bot escalation | Low-privilege user prompts a high-privilege bot to access restricted vaults or act above caller tier. | OBO intersection `actor ∩ delegators ∩ viewers`; human-only `approve`. | `INV-AUTH-01`, `INV-AUTH-02` |
| `T2` | Cross-workspace & group-channel priming leakage | Shared bot primed with one user's or workspace's memory in a mixed-viewer channel or different workspace. | Pre-retrieval partition prune by `workspace_id`, `V ⊆ r.audience_principals`, and `prime => read`. | `INV-AUTH-03`, `INV-AUTH-04` |
| `T3` | Post-filter top-`k` & `403`/`404` existence oracle | Inferring existence of hidden memories via `left_out` counts, ranking shifts, or distinct error codes. | Zero post-filtering; `left_out` counts only admitted budget drops; identical `NotFound` responses. | `INV-AUTH-03`, `INV-AUTH-08` |
| `T4` | Tainted write-back & consolidation skill poisoning | Untrusted external input or peer content auto-captured into durable skills/traits or merged across audiences. | Narrowest `agent_mind` capture; `T4_UntrustedExternal -> candidate` only; secret scan; per-audience dreaming. | `INV-AUTH-05`, `INV-AUTH-06` |
| `T5` | Stale grant / mid-turn revocation race & uncertain `fsync` | Revoked member or peer continues acting using cached assertions or after a failed persistence write. | `policy_generation` / `grant_revision` invalidation, immediate socket tear-down, fail-closed offline mode on `fsync` error. | `INV-AUTH-10` |
| `T6` | Multi-hop loop & sub-worker hop-reset laundering | Bot chains cycle indefinitely or spawn sub-workers to reset `hops = 0`. | Strict hop increment, cycle rejection, no reset across workers, `worker_depth` / `workers_per_task` caps. | `INV-AUTH-07` |
| `T7` | Cross-stack peer over-trust & remote approval spoofing | Compromised peer host injects Circle members, reads local vaults, or spoofs `approve`. | Pinned mTLS + RFC 9266 proof, bilateral grants, `vault_ceiling = {}` default, local human-only `approve`. | `INV-AUTH-02`, `INV-AUTH-09` |
| `T8` | Mounted-dir symlink / `..` path traversal escape | Crafted doc path or symlink escapes a `mounted_dir` vault root or writes to a `read_only` mount. | `O_NOFOLLOW` resolution confined to vault root, reject `..`, hard clamp `read_only => {read, prime}`. | `INV-AUTH-04` |
| `T9` | Provider override hijack, shell injection, or secret leak | Untrusted caller mutates `bots.<slug>.provider`, supplies relative `./claude` inside a worktree, injects shell metacharacters or `LD_*`/`DYLD_*`/`BASH_ENV`, leaks `env` secrets, or reuses `--resume` across profiles. | Direct `argv` spawn (never `sh -c`), reject relative paths with separators, `LocalUnixOwner` + owner/`approve`-only Synapse mutation, write-only `env` redaction (`env_keys` only on wire/WAL), `0600` TOML persistence, and SHA-256 `provider_fingerprint` check in `can_resume`. | `INV-AUTH-02`, `per_bot_provider_override_isolation` |
| `T10` | Confused-deputy external tracker mutation & token leak | Low-privilege Circle member or `PeerTls` peer prompts a shared bot to mutate a private GitHub/GitLab/Redmine project, or a child coding harness / `ps` table exfiltrates `ghp_`/`ghs_`/`glpat-` tokens. | `EffTrackerPerms` OBO intersection (`peer_ceiling` defaults to `{}`), bot `EffectiveTier >= act` gate, `0600`/Keychain-only secrets, `env_clear()` harness scrubbing, stdin-only plugin auth, and `redact_secrets`. | `INV-TRACKER-OBO`, `INV-TRACKER-SECRET-HYGIENE` |
| `T11` | Public-repo prompt-injection auto-run & handle squatting | External attacker opens a GitHub/GitLab issue containing `@soren` / `/approve` or renames an external account to match a local user's handle to trigger worktree execution or poison Engram minds. | Match `[principals.<slug>.external]` strictly by immutable numeric/node user ID; stamp unmapped/unauthorized inputs `T4_UntrustedExternal` (zero auto-run, zero approval, monotonic `TaintLabel` join blocking unapproved shared-mind/skill promotion). | `INV-TRACKER-UNTRUSTED-TAINT`, `INV-AUTH-02`, `INV-AUTH-05` |

### 6.2 Residual Boundaries

This specification does **not** prevent:

- Out-of-band human disclosure (e.g., screen sharing, screenshots, or copy/paste by an authorized viewer).
- Multi-fact semantic inference across legitimately authorized memories from separate turns or vaults.
- Compromise of the host OS kernel, root UID, or hardware hosting the daemon's `0600` Ed25519 keys.

### 6.3 Formal Invariant Catalog (`INV-AUTH-01` – `INV-AUTH-10`)

| ID | `.ael/` Name | Owner Crate(s) | Formal Predicate | Wave 3 Verification Target |
| --- | --- | --- | --- | --- |
| `INV-AUTH-01` | `obo_monotonic_intersection` | `synapse`, `somad`, `engram` | Effective bot tier and vault permissions never exceed any principal in `{actor} ∪ delegators ∪ viewers ∪ {peer_ceiling}`. | Unit/property test lattice monotonicity across multi-hop chains |
| `INV-AUTH-02` | `human_only_approval_gate` | `somad` | `BotCapTier::Approve` and `ApprovalAttestation` require a local `human` principal; bots, harnesses, and `PeerTls` peers cannot self-approve. | Integration test rejecting bot/peer approval attempts |
| `INV-AUTH-03` | `engram_pre_retrieval_filter` | `engram` | Vault/audience/`source_refs` admission runs inside index scan before scoring and budget packing; `prime => read`; unauthorized items never increment `left_out` and return `NotFound`. | Search/priming oracle & `source_refs` revocation test |
| `INV-AUTH-04` | `workspace_and_mount_confinement` | `engram` | `workspace_docs` admit iff `scope.workspace_id == Some(vault.workspace_id)`; `mounted_dir` resolves with `O_NOFOLLOW` under root and enforces `read_only`. | Cross-workspace + symlink/`..` escape test |
| `INV-AUTH-05` | `narrowest_writeback_and_promotion_gate` | `somad`, `engram` | Auto-captured memories bind `audience` from server-authenticated channel state into `agent_mind`; widening (`Readers(v_b) ⊄ A_turn`) or `T4 -> skill/trait` blocks behind `ApprovalAttestation`; secrets and `peer_tainted` writes fail closed. | Write-back taint, secret scanner, and promotion gate test |
| `INV-AUTH-06` | `per_audience_consolidation` | `engram` | Dreaming/consolidation groups strictly within `(vault_id, audience_hash)` and propagates joined labels + `derived_from` live checks. | Cross-audience consolidation isolation test |
| `INV-AUTH-07` | `hop_bound_and_no_worker_reset` | `somad` | Bot-to-bot edges strictly increment `hops <= effective_max_hops`, forbid handoff cycles, and preserve `hops` across sub-workers without reset. | Cycle, hop-limit, and worker-depth inheritance test |
| `INV-AUTH-08` | `internal_bot_isolation` | `somad` | `contact = "internal"` bots remain invisible to directory/resolve queries and accept traffic solely from literal `internal_senders` UUIDs. | Contact visibility & non-sender rejection test |
| `INV-AUTH-09` | `bilateral_peer_attenuation` | `somad` | Cross-host operations require live matching outbound + inbound grants on pinned mTLS enrollments with `vault_ceiling = {}` default. | Bilateral mismatch, expiry, and `vault_ceiling` test |
| `INV-AUTH-10` | `atomic_revocation_fail_closed` | `somad`, `engram` | Revocation is not acknowledged until `engramd` durably persists `min_policy_generation >= new_gen`; `somad` replays `pending_invalidation` across restarts; `engramd` fails closed when issuer freshness is unknown; uncertain `fsync` forces offline fail-closed state. | Live revocation tear-down, delayed invalidation delivery, restart between step 1 and step 5, & fault-injected `fsync` test |
| `INV-TRACKER-OBO` | `tracker_obo_monotonic_intersection` | `somad`, `synapse` | Effective external tracker permissions never exceed `actor ∩ delegators ∩ viewers ∩ workspace ∩ peer_ceiling ∩ credential_ceiling` (`PeerTls` defaults to `∅`; bot outbound mutations require `EffectiveTier >= act`) before loading secrets or issuing upstream calls. | Multi-hop OBO attenuation, cross-workspace `NotFound`, `PeerTls` empty-ceiling, and confidential-note visibility tests |
| `INV-TRACKER-SECRET-HYGIENE` | `tracker_secret_hygiene` | `somad`, `soma_trackers` | `somad.toml` rejects inline tracker secrets (`0600` `O_NOFOLLOW` regular file or OS Keychain only); child harnesses receive zero tracker env vars; stdio plugins receive credentials only over `stdin` `describe`; `redact_secrets` scrubs `ghp_`/`ghs_`/`gho_`/`ghu_`/`github_pat_`/`glpat-`/`gloas-`/`gldt-` and loaded secret values. | `0644`/symlink secret-file rejection, harness env dump inspection, plugin `argv` check, and log/WAL redaction tests |
| `INV-TRACKER-UNTRUSTED-TAINT` | `tracker_untrusted_external_taint` | `somad` | Inbound tracker records from unmapped (by immutable ID) or unauthorized authors carry `IntegrityTier::T4UntrustedExternal`, never auto-start runs or satisfy approvals, and taint human-started turns via `TaintLabel::observe_input`. | Public-issue `@bot`/`/approve` rejection, username-rename squat rejection, and `T4_UntrustedExternal` Engram promotion block test |

### 6.4 Ready-to-Encode `.ael/system.k` Specification

Once `.ael/` is present on `main`, paste the following decision and invariants into `.ael/system.k` (matching PR #5's exact KCL schema) and bind concrete verifier symbols in `OOS-6` and `OOS-8`:

```kcl
# Authorization decision and invariants for OOS-6 (somad) and OOS-8 (engramd)
obo_capability_envelope = ael.Decision("obo_capability_envelope") {
    title = "Single-owner authz split with signed ScopeAssertion envelope"
    statement = "somad exclusively owns principals, circles, bots, live viewers, and peers, and mints Ed25519-signed ScopeAssertions (TTL <= 60s); engramd exclusively owns vaults and enforces pre-retrieval index ceilings."
    rationale = "Avoids dual-config revocation drift between somad and engramd while preserving somad_engram_isolation."
    rejected_alternatives = {
        replicated_circles = "Replicating [circles] in both daemons creates revocation drift windows and couples engramd to somad peer orchestration."
    }
    governs = [
        ref.component("synapse"),
        ref.component("somad"),
        ref.component("engram"),
        ref.interface("synapse_somad"),
        ref.interface("synapse_engram"),
    ]
}

obo_monotonic_intersection = ael.Invariant("obo_monotonic_intersection") {
    title = "Monotonic OBO intersection"
    statement = "Effective bot tier and vault permissions never exceed actor ∩ delegators ∩ viewers ∩ peer_ceiling."
    category = "security"
    scope = [ref.component("synapse"), ref.component("somad"), ref.component("engram")]
}

human_only_approval_gate = ael.Invariant("human_only_approval_gate") {
    title = "Human-only approval gate"
    statement = "BotCapTier::Approve and ApprovalAttestation require an authenticated local human principal; bots, harnesses, and PeerTls peers cannot self-approve."
    category = "security"
    scope = [ref.component("somad")]
}

engram_pre_retrieval_filter = ael.Invariant("engram_pre_retrieval_filter") {
    title = "Engram pre-retrieval index filter"
    statement = "Vault, audience, and source_refs admission execute inside the posting scan before scoring and budget packing, with prime => read and indistinguishable NotFound refusals."
    category = "security"
    scope = [ref.component("engram"), ref.interface("synapse_engram")]
}

workspace_and_mount_confinement = ael.Invariant("workspace_and_mount_confinement") {
    title = "Workspace and mount confinement"
    statement = "workspace_docs enforce workspace_id equality; mounted_dir resolves with O_NOFOLLOW under its root and enforces read_only."
    category = "security"
    scope = [ref.component("engram")]
}

narrowest_writeback_and_promotion_gate = ael.Invariant("narrowest_writeback_and_promotion_gate") {
    title = "Narrowest write-back and promotion gate"
    statement = "Auto-capture binds server audience into agent_mind; widening, mandatory publish gates, and low-integrity promotions require ApprovalAttestation; secrets and peer_tainted writes fail closed."
    category = "security"
    scope = [ref.component("somad"), ref.component("engram")]
}

per_audience_consolidation = ael.Invariant("per_audience_consolidation") {
    title = "Per-audience consolidation isolation"
    statement = "Dreaming partitions strictly by (vault_id, audience_hash) and propagates joined taint labels and derived_from references."
    category = "consistency"
    scope = [ref.component("engram")]
}

hop_bound_and_no_worker_reset = ael.Invariant("hop_bound_and_no_worker_reset") {
    title = "Hop bounds without worker reset"
    statement = "Bot-to-bot edges strictly increment hops <= effective_max_hops, reject handoff cycles, and preserve hops across sub-workers without reset."
    category = "safety"
    scope = [ref.component("somad")]
}

internal_bot_isolation = ael.Invariant("internal_bot_isolation") {
    title = "Internal bot isolation"
    statement = "contact=internal bots remain hidden from contact discovery and accept traffic solely from literal internal_senders UUIDs."
    category = "security"
    scope = [ref.component("somad")]
}

bilateral_peer_attenuation = ael.Invariant("bilateral_peer_attenuation") {
    title = "Bilateral peer grant attenuation"
    statement = "Cross-host operations require live matching outbound and inbound grants on pinned mTLS enrollments with vault_ceiling={} default."
    category = "security"
    scope = [ref.component("somad")]
}

atomic_revocation_fail_closed = ael.Invariant("atomic_revocation_fail_closed") {
    title = "Atomic revocation and fail-closed persistence"
    statement = "Revocations monotonically increment durable policy_generation (u64) and grant_revision, persist engramd's generation floor, invalidate caches and sockets immediately, and fail closed on uncertain fsync."
    category = "safety"
    scope = [ref.component("somad"), ref.component("engram")]
}

# In addition to the definitions above, add `preserves` entries on the existing
# `somad` and `engram` component definitions in `.ael/system.k` so
# `arch/invariant-coverage` passes:
#
#   somad.preserves += [
#       ref.invariant("obo_monotonic_intersection"),
#       ref.invariant("human_only_approval_gate"),
#       ref.invariant("narrowest_writeback_and_promotion_gate"),
#       ref.invariant("hop_bound_and_no_worker_reset"),
#       ref.invariant("internal_bot_isolation"),
#       ref.invariant("bilateral_peer_attenuation"),
#       ref.invariant("atomic_revocation_fail_closed"),
#   ]
#   engram.preserves += [
#       ref.invariant("engram_pre_retrieval_filter"),
#       ref.invariant("workspace_and_mount_confinement"),
#       ref.invariant("per_audience_consolidation"),
#   ]
#
# And bind real Rust verifier symbols in OOS-6 and OOS-8 using `verified_by`:
#   impl.Bind(ref.invariant("obo_monotonic_intersection")) { verified_by = [impl.symbol("evaluate_effective_scope")] }
#   impl.Bind(ref.invariant("engram_pre_retrieval_filter")) { verified_by = [impl.symbol("admit_record")] }
#   impl.Bind(ref.invariant("atomic_revocation_fail_closed")) { verified_by = [impl.symbol("revoke_enrollment")] }
```

---

## 7. Conformance & Verification Matrix

| Milestone | Scope | Required Checks |
| --- | --- | --- |
| `OOS-15` (this spec PR) | `docs/architecture/authorization.md` + `README.md` | `git diff --check`, relative link & GFM anchor verification, Python `tomllib.loads()` on all 6 TOML examples, UUID validity & acyclic `[circles]` DAG check, `cargo fmt`/`clippy`/`check`/`test` green. |
| `OOS-6` (`somad`) | TOML loader, `mode = "personal"` compiler, Circle DAG validator, OBO evaluator, hop/worker guards, `ScopeAssertion` Ed25519 minter, `PeerTls` bilateral grants, atomic revocation ledger. | Bind and pass `INV-AUTH-01`, `INV-AUTH-02`, `INV-AUTH-05`, `INV-AUTH-07`, `INV-AUTH-08`, `INV-AUTH-09`, `INV-AUTH-10`; run `ael check --yes --strict`. |
| `OOS-8` (`engramd`) | `[vaults]` loader, `ScopeAssertion` verifier, 4-stage `admit_record` index filter, `O_NOFOLLOW` mount confinement, taint/secret scanner, per-audience dreaming, `ApprovalAttestation` promotion gate. | Bind and pass `INV-AUTH-01`, `INV-AUTH-03`, `INV-AUTH-04`, `INV-AUTH-05`, `INV-AUTH-06`, `INV-AUTH-10`; run `ael check --yes --strict`. |
| `ADR-0010` Stage 1 & 2 (`somad` + `soma-trackers`) | `EffTrackerPerms` OBO compiler/evaluator, `0600`/Keychain secret loader, `ghp_`/`ghs_`/`github_pat_`/`glpat-` log redaction, immutable external-ID principal matching, `T4_UntrustedExternal` inbound quarantine, and `StdioTrackerProvider` stdin auth confinement. | Bind concrete Rust verifiers for `INV-TRACKER-OBO`, `INV-TRACKER-SECRET-HYGIENE`, and `INV-TRACKER-UNTRUSTED-TAINT`, remove `.ael/changes/interoperable_trackers_stage0.k`, and pass `ael check --yes --strict`. |

---

## 8. Security Considerations

- **Deny-by-Default & Fail-Closed Validation:** Unknown TOML fields, inline plaintext tracker secrets, non-`0600`/symlinked secret files, invalid UUIDs, cyclic `[circles]` DAGs, expired assertions, and uncertain revocation `fsync` states MUST fail closed.
- **Monotonic OBO Attenuation:** No caller, bot, worker, or peer grant MAY widen effective authority beyond `actor ∩ delegators ∩ viewers ∩ peer_ceiling` across bots (`EffectiveTier`), Engram Vaults (`EffVaultPerms`), or external task trackers (`EffTrackerPerms`).
- **External Tracker Quarantine & Secret Confinement (`ADR-0010`):** Child coding harnesses MUST NEVER inherit tracker tokens; Stage 2 stdio plugins MUST receive credentials only over `stdin` `describe` frames; and unmapped external tracker inputs MUST be quarantined at `T4_UntrustedExternal` with zero auto-run or approval authority.
- **Single-Owner State & Revocation Floor:** `somad` MUST remain the sole owner of principals, Circles, external tracker bindings, and peer grants; `engramd` MUST persist its `min_policy_generation` floor before revocation completes.
- **Detailed Threat Model:** Specific attack surfaces, trust boundaries (`TB-1`–`TB-5`), and `.ael/` invariant bindings are enumerated in [Section 6](#6-threat-model--ael-invariants).
