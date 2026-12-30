---
id: ADR-0007
title: Apple-First Local-Node Desktop Invariant and Tailscale Networking
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - docs/design/soma-clients.md
  - docs/architecture/onboarding-discovery.md
  - docs/architecture/group-chat-pairing.md
  - DESIGN.md
---

# ADR-0007: Apple-First Local-Node Desktop Invariant and Tailscale Networking

## Status

Accepted (2026-12-30).

## Context

Desktop clients that connect directly to arbitrary remote servers duplicate federation, offline state, and key-management logic inside the UI. Requiring a hosted cloud relay adds operational cost, latency, and privacy risk for personal and family setups.

## Decision

1. **Local-Node Desktop Invariant:** **Soma Desktop** (`apps/desktop`) **always** operates against a local **Soma Node** (`soma`) on the same machine. It attaches to any healthy running local node (`ExternalService`) or spawns its bundled `soma` binary on confirmed absence (`DesktopManaged`). Desktop **never** connects directly to external nodes; cross-host federation happens Node-to-Node.
2. **Apple-First Client Roadmap:** Prioritize macOS (GPUI `Soma Desktop`) and terminal (`Soma TUI`), followed by a native iOS client (`OOS-19`). Unlike Desktop, iOS always connects to an external Soma Node over Synapse.
3. **Tailscale-First Networking:** Use **Tailscale** (Rex-style host integration) for external connections (iOS → Soma Node and federated Node-to-Node peers over `ALPN synapse-invite/1` → `synapse-peer/1`), avoiding hosted cloud relay infrastructure.

## Consequences

### Positive

- Federation, pinned SPKI peer trust, and key storage live once in `somad`, never duplicated in Desktop UI code.
- Personal and family stacks achieve encrypted remote access with zero hosted cloud dependencies.
- Local work stays usable when remote federated peers go offline.

### Trade-offs & Negative

- External connections require Tailscale on the host machine (and client device for mobile).
- Desktop must manage `ExternalService` attach vs. `DesktopManaged` spawn locking, version mismatch banners, and safe quit-with-active-runs prompts.
