---
id: ADR-0006
title: Circles, Vaults, and On-Behalf-Of Federated Authorization
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - docs/architecture/authorization.md
  - docs/architecture/onboarding-discovery.md
  - docs/architecture/terminology.md
  - docs/architecture/profiles-spaces.md
  - docs/architecture/group-chat-pairing.md
  - docs/protocol/synapse.md
  - .ael/system.k
---

# ADR-0006: Circles, Vaults, and On-Behalf-Of Federated Authorization

## Status

Accepted (2026-12-30).

## Context

Soma must scale seamlessly from a single-user workstation to families and multi-team organizations with federated hosts. Replicating `[circles]` membership across both `somad` and `engramd` creates revocation drift windows and couples `engramd` to peer orchestration. Ambient or post-retrieval filtering risks leaking unauthorized memory fragments into search scores or LLM priming contexts.

## Decision

Adopt a deny-by-default authorization topology with single-owner state split across daemons:

- **`somad`** exclusively owns cryptographic `Principal` identities, `Circle` DAGs (depth `<= 8`), bot capability tiers, live viewers, approvals, and bilateral `PeerTls` grants, and mints Ed25519-signed `ScopeAssertion` capability envelopes (`TTL <= 60s`).
- **`engramd`** exclusively owns `[vaults]` and executes a pre-retrieval admission filter inside the posting scan before scoring or budget packing (`prime => read`, indistinguishable `NotFound` refusals).
- **On-Behalf-Of (OBO) monotonic intersection:** Effective capability never exceeds `actor ∩ delegators ∩ viewers ∩ peer_ceiling`.
- **Human-only approvals, hop bounds, internal bot isolation, narrowest write-back, per-audience consolidation, and atomic revocation** (`policy_generation` / `min_policy_generation` floor persisted fail-closed before revocation completes).

## Consequences

### Positive

- One policy engine serves personal (`mode = "personal"` compile-time expansion), standard, and organization topologies with zero runtime backdoors.
- Revocations cannot drift between duplicated Circle configs across daemons.
- Pre-retrieval admission prevents existence oracles and cross-audience memory leaks.

### Trade-offs & Negative

- `somad` and `engramd` must coordinate `ScopeAssertion` keys and `policy_generation` floors cleanly.
- Cross-host peers default to `vault_ceiling = {}` and require explicit bilateral grants for every permitted action.
