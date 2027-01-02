import ael
import ael.impl
import ael.ref

# ==============================================================================
# Components
# ==============================================================================

# Grouping parents (no `owns`; children inherit `forbids`)

clients = ael.Component("clients") {
    title = "Client Applications"
    statement = "User-facing desktop, terminal, and launcher clients that communicate over Synapse."
    forbids = [
        ael.Forbid(ref.component("somad")) {
            per = [ref.decision("client_sdk_boundary")]
            reason = "Clients must talk to somad via soma-client or Synapse, never somad internals."
        }
        ael.Forbid(ref.component("engram")) {
            per = [ref.decision("client_sdk_boundary")]
            reason = "Clients must never depend on engram internals."
        }
        ael.Forbid(ref.component("engram_client")) {
            per = [ref.decision("client_sdk_boundary")]
            reason = "Clients depend only on soma-client / Synapse; direct engram-client access requires a spec change."
        }
        ael.Forbid(ref.component("heme")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "Clients must not depend on agent loop harness implementations."
        }
        ael.Forbid(ref.component("soma_trackers")) {
            per = [ref.decision("interoperable_tracker_boundary")]
            reason = "Clients interact with external trackers exclusively through somad over Synapse, never importing tracker adapters."
        }
    ]
}

sdks = ael.Component("sdks") {
    title = "Client SDKs"
    statement = "Typed Rust SDK crates wrapping the Synapse wire protocol for each daemon."
    forbids = [
        ael.Forbid(ref.component("somad")) {
            per = [ref.decision("synapse_wire_ownership")]
            reason = "SDK crates speak Synapse over the wire and must not depend on daemon internals."
        }
        ael.Forbid(ref.component("engram")) {
            per = [ref.decision("synapse_wire_ownership")]
            reason = "SDK crates speak Synapse over the wire and must not depend on daemon internals."
        }
        ael.Forbid(ref.component("heme")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "SDK crates must not depend on agent harness crates."
        }
        ael.Forbid(ref.component("soma_trackers")) {
            per = [ref.decision("interoperable_tracker_boundary")]
            reason = "SDK crates speak Synapse over the wire and must not depend on server-side tracker adapters."
        }
        ael.Forbid(ref.component("clients")) {
            per = [ref.decision("client_sdk_boundary")]
            reason = "SDK crates are lower-level than clients and must not import UI apps."
        }
    ]
}

# Leaf wire protocol

synapse = ael.Component("synapse") {
    title = "Synapse Wire Protocol"
    statement = "Open wire protocol types and contracts shared by somad, engram, tracker providers, SDKs, and clients."
    runtime = "in_process_rust_crate"
    implements = [
        ref.interface("synapse_somad"),
        ref.interface("synapse_engram"),
        ref.interface("tracker_provider_protocol"),
    ]
    forbids = [
        ael.Forbid(ref.component("somad")) {
            per = [ref.decision("synapse_wire_ownership")]
            reason = "synapse is a leaf contract crate and must not depend on somad."
        }
        ael.Forbid(ref.component("engram")) {
            per = [ref.decision("synapse_wire_ownership")]
            reason = "synapse is a leaf contract crate and must not depend on engram."
        }
        ael.Forbid(ref.component("soma_trackers")) {
            per = [ref.decision("interoperable_tracker_boundary")]
            reason = "synapse is the lowest-level contract crate and must not depend on soma-trackers."
        }
        ael.Forbid(ref.component("sdks")) {
            per = [ref.decision("synapse_wire_ownership")]
            reason = "synapse defines wire contracts without depending on SDK crates."
        }
        ael.Forbid(ref.component("heme")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "synapse must not depend on any agent harness implementation."
        }
        ael.Forbid(ref.component("clients")) {
            per = [ref.decision("client_sdk_boundary")]
            reason = "synapse must not depend on client applications."
        }
    ]
    preserves = [ref.invariant("unsafe_code_forbidden")]
}

# Leaf interoperable tracker protocol and adapters

soma_trackers = ael.Component("soma_trackers") {
    title = "Soma Common Tracker Protocol & Adapters"
    statement = "Leaf workspace crate (`crates/soma-trackers`) defining the normalized TrackerProvider contract, capability negotiation, compiled first-party adapters (Built-in, GitHub Issues, GitLab Issues, Redmine), and Stage 2 StdioTrackerProvider plugin bridge (ADR-0010)."
    runtime = "in_process_rust_crate"
    uses = [
        ael.Use(ref.component("synapse")) {
            purpose = "Reuse canonical Synapse binary framing, IDs, capability descriptors, and tracker-provider-frame schema contracts."
            via = [ref.interface("tracker_provider_protocol")]
        }
    ]
    consumes = [ref.interface("tracker_provider_protocol")]
    forbids = [
        ael.Forbid(ref.component("somad")) {
            per = [ref.decision("interoperable_tracker_boundary")]
            reason = "soma-trackers is a leaf adapter crate consumed by somad and must never import daemon internals."
        }
        ael.Forbid(ref.component("engram")) {
            per = [ref.decision("somad_engram_isolation")]
            reason = "soma-trackers must never depend on engram internals."
        }
        ael.Forbid(ref.component("sdks")) {
            per = [ref.decision("interoperable_tracker_boundary")]
            reason = "soma-trackers depends only on synapse framing/wire contracts, never client SDKs."
        }
        ael.Forbid(ref.component("heme")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "soma-trackers must not depend on agent loop harnesses."
        }
        ael.Forbid(ref.component("clients")) {
            per = [ref.decision("client_sdk_boundary")]
            reason = "soma-trackers must not depend on client applications."
        }
    ]
    preserves = [
        ref.invariant("unsafe_code_forbidden"),
        ref.invariant("tracker_secret_hygiene"),
    ]
}

# Client SDKs

soma_client = ael.Component("soma_client") {
    parent = ref.component("sdks")
    title = "Soma Client SDK"
    statement = "Rust SDK client for somad over the Synapse wire protocol."
    runtime = "in_process_rust_crate"
    uses = [
        ael.Use(ref.component("synapse")) {
            purpose = "Reuse canonical Synapse wire types and protocol version."
            via = [ref.interface("synapse_somad")]
        }
    ]
    consumes = [ref.interface("synapse_somad")]
    forbids = [
        ael.Forbid(ref.component("engram_client")) {
            per = [ref.decision("synapse_wire_ownership")]
            reason = "Keep somad and engram client SDKs decoupled."
        }
    ]
    preserves = [ref.invariant("unsafe_code_forbidden")]
}

engram_client = ael.Component("engram_client") {
    parent = ref.component("sdks")
    title = "Engram Client SDK"
    statement = "Rust SDK client for engramd over the Synapse wire protocol."
    runtime = "in_process_rust_crate"
    uses = [
        ael.Use(ref.component("synapse")) {
            purpose = "Reuse canonical Synapse wire types and protocol version."
            via = [ref.interface("synapse_engram")]
        }
    ]
    consumes = [ref.interface("synapse_engram")]
    forbids = [
        ael.Forbid(ref.component("soma_client")) {
            per = [ref.decision("synapse_wire_ownership")]
            reason = "Keep engram and somad client SDKs decoupled."
        }
    ]
    preserves = [ref.invariant("unsafe_code_forbidden")]
}

# Core daemons

somad = ael.Component("somad") {
    title = "Soma Node (somad / soma)"
    statement = "Always-on orchestration host (binary: `soma`, internal crate: `crates/somad`) owning live sessions, issues, runs, approvals, Circles, and federation. Embeds/manages `engram` by default or connects via `engram-client`."
    runtime = "rust_daemon"
    uses = [
        ael.Use(ref.component("synapse")) {
            purpose = "Serve the somad side of the Synapse v0.1 wire protocol."
            via = [ref.interface("synapse_somad")]
        }
        ael.Use(ref.component("engram_client")) {
            purpose = "Query and write durable memory, recall, priming, and workspace docs via engram-client over Synapse."
        }
        ael.Use(ref.component("soma_trackers")) {
            purpose = "Synchronize per-project issues, comments, statuses, and relations across Built-in, GitHub, GitLab, Redmine, and stdio plugin tracker providers (ADR-0010)."
        }
    ]
    implements = [ref.interface("synapse_somad")]
    consumes = [
        ref.interface("synapse_engram"),
        ref.interface("external_harness"),
        ref.interface("tracker_provider_protocol"),
    ]
    forbids = [
        ael.Forbid(ref.component("engram")) {
            per = [ref.decision("somad_engram_isolation")]
            reason = "somad talks to engram strictly via engram-client, never by importing engram internals."
        }
        ael.Forbid(ref.component("heme")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "heme plugs into somad strictly through the external harness trait/protocol, never as a direct dependency."
        }
        ael.Forbid(ref.component("clients")) {
            per = [ref.decision("client_sdk_boundary")]
            reason = "The daemon must not depend on client applications."
        }
    ]
    preserves = [
        ref.invariant("unsafe_code_forbidden"),
        ref.invariant("obo_monotonic_intersection"),
        ref.invariant("human_only_approval_gate"),
        ref.invariant("narrowest_writeback_and_promotion_gate"),
        ref.invariant("hop_bound_and_no_worker_reset"),
        ref.invariant("internal_bot_isolation"),
        ref.invariant("bilateral_peer_attenuation"),
        ref.invariant("atomic_revocation_fail_closed"),
        ref.invariant("early_turn_priming_degradation"),
        ref.invariant("worktree_and_harness_isolation"),
        ref.invariant("per_bot_provider_override_isolation"),
        ref.invariant("tracker_obo_monotonic_intersection"),
        ref.invariant("tracker_secret_hygiene"),
        ref.invariant("tracker_untrusted_external_taint"),
        ref.invariant("shared_terminology_obo_and_priming_isolation"),
        ref.invariant("profiles_spaces_isolation_and_privilege_split"),
        ref.invariant("group_chat_pairing_isolation_and_narrowing"),
    ]
}

engram = ael.Component("engram") {
    title = "Engram Memory Service (engram)"
    statement = "Markdown memory, recall, priming, and dual-scope Documents service (binary: `engram`, crate: `crates/engram`). Embedded/managed by `soma` by default or run standalone."
    runtime = "rust_daemon"
    uses = [
        ael.Use(ref.component("synapse")) {
            purpose = "Serve the engram side of the Synapse v0.1 wire protocol."
            via = [ref.interface("synapse_engram")]
        }
    ]
    implements = [ref.interface("synapse_engram")]
    forbids = [
        ael.Forbid(ref.component("somad")) {
            per = [ref.decision("somad_engram_isolation")]
            reason = "engram is a standalone service and must never depend on somad."
        }
        ael.Forbid(ref.component("soma_client")) {
            per = [ref.decision("somad_engram_isolation")]
            reason = "engram must not depend on somad's client SDK."
        }
        ael.Forbid(ref.component("soma_trackers")) {
            per = [ref.decision("interoperable_tracker_boundary")]
            reason = "engram owns memory and documents only and must never depend on task tracker adapters."
        }
        ael.Forbid(ref.component("heme")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "engram must not depend on agent loop harnesses."
        }
        ael.Forbid(ref.component("clients")) {
            per = [ref.decision("client_sdk_boundary")]
            reason = "engram must not depend on client applications."
        }
    ]
    preserves = [
        ref.invariant("unsafe_code_forbidden"),
        ref.invariant("obo_monotonic_intersection"),
        ref.invariant("engram_pre_retrieval_filter"),
        ref.invariant("workspace_and_mount_confinement"),
        ref.invariant("narrowest_writeback_and_promotion_gate"),
        ref.invariant("per_audience_consolidation"),
        ref.invariant("atomic_revocation_fail_closed"),
        ref.invariant("shared_terminology_obo_and_priming_isolation"),
    ]
}

# Harness

heme = ael.Component("heme") {
    title = "Heme Agent Harness"
    statement = "Deferred standalone supervised agent loop harness conforming to the external harness contract."
    runtime = "in_process_rust_crate"
    implements = [ref.interface("external_harness")]
    forbids = [
        ael.Forbid(ref.component("somad")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "heme plugs into somad strictly via the external harness trait/protocol, never importing somad internals."
        }
        ael.Forbid(ref.component("engram")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "heme must not depend directly on engram internals."
        }
        ael.Forbid(ref.component("soma_trackers")) {
            per = [ref.decision("interoperable_tracker_boundary")]
            reason = "heme must not depend on server-side tracker adapters."
        }
        ael.Forbid(ref.component("sdks")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "heme is a harness adapter and must not depend on client SDKs."
        }
        ael.Forbid(ref.component("clients")) {
            per = [ref.decision("external_harness_boundary")]
            reason = "heme must not depend on client applications."
        }
    ]
    preserves = [ref.invariant("unsafe_code_forbidden")]
}

# Client applications

soma_desktop = ael.Component("soma_desktop") {
    parent = ref.component("clients")
    aliases = ["oxi"]
    title = "Soma Desktop Client"
    statement = "Native GPUI desktop client for Soma (`apps/desktop`, binary: `soma-desktop`) communicating via soma-client / Synapse."
    runtime = "rust_gui_app"
    uses = [
        ael.Use(ref.component("soma_desktop_ui")) {
            purpose = "Compose Desktop views and the standalone --showcase gallery from reusable GPUI primitives."
        }
        ael.Use(ref.component("soma_client")) {
            purpose = "Communicate with somad using the typed Rust client SDK."
        }
        ael.Use(ref.component("synapse")) {
            purpose = "Reference canonical Synapse wire types where needed."
            via = [ref.interface("synapse_somad")]
        }
    ]
    consumes = [ref.interface("synapse_somad")]
    preserves = [ref.invariant("unsafe_code_forbidden")]
}

soma_desktop_ui = ael.Component("soma_desktop_ui") {
    parent = ref.component("soma_desktop")
    title = "Soma Desktop UI Primitives"
    statement = "Composable GPUI design-system primitives under `apps/desktop/src/ui/` depending only on `gpui` and shared tokens, independent of node/bridge/state/app."
    runtime = "rust_module"
    forbids = [
        ael.Forbid(ref.component("soma_client")) {
            reason = "UI primitives must remain pure presentation components without network or SDK coupling."
        }
        ael.Forbid(ref.component("synapse")) {
            reason = "UI primitives must use typed view props rather than Synapse wire structs."
        }
    ]
    preserves = [ref.invariant("unsafe_code_forbidden")]
}

soma_tui = ael.Component("soma_tui") {
    parent = ref.component("clients")
    aliases = ["pulse"]
    title = "Soma TUI Client"
    statement = "Keyboard-first Ratatui terminal client for Soma (`apps/tui`, binary: `soma-tui`) communicating via soma-client / Synapse."
    runtime = "rust_tui_app"
    uses = [
        ael.Use(ref.component("soma_client")) {
            purpose = "Communicate with somad using the typed Rust client SDK."
        }
        ael.Use(ref.component("synapse")) {
            purpose = "Reference canonical Synapse wire types where needed."
            via = [ref.interface("synapse_somad")]
        }
    ]
    consumes = [ref.interface("synapse_somad")]
    preserves = [ref.invariant("unsafe_code_forbidden")]
}

raybot = ael.Component("raybot") {
    parent = ref.component("clients")
    title = "Raybot Raycast Extension"
    statement = "TypeScript Raycast extension speaking the daemon wire protocol over a local Unix socket (outside the Cargo workspace)."
    runtime = "raycast_extension"
    consumes = [ref.interface("synapse_somad")]
    description = "Currently targets the legacy botd wire schema under apps/raybot/protocol/; Synapse migration is tracked separately."
}

ci_tooling = ael.Component("ci_tooling") {
    title = "CI Architecture Boundary Checks"
    statement = "Cargo metadata dependency-graph and docs governance checkers enforcing workspace boundaries and ADR/living-spec integrity (ADR-0002, ADR-0008)."
    runtime = "python_cli"
    preserves = [ref.invariant("synapse_domain_split")]
}

# ==============================================================================
# Interfaces
# ==============================================================================

synapse_somad = ael.Interface("synapse_somad") {
    title = "Synapse Orchestration Protocol (somad)"
    statement = "Wire contract for live orchestration served by somad: inbox, projects, boards/workflows, issues, sub-issues, runs, chat/sessions, approvals, and federated host handoffs."
    mechanism = "wire"
    compatibility = "synapse 0.1.x"
    delivery = "Unix socket and authenticated TCP/TLS"
    preserves = [ref.invariant("synapse_domain_split")]
}

synapse_engram = ael.Interface("synapse_engram") {
    title = "Synapse Memory Protocol (engram)"
    statement = "Wire contract for durable state served by engramd: Markdown memory store, recall, priming, and dual-scope Documents (always-accessible mounted directories and workspace-specific documents)."
    mechanism = "wire"
    compatibility = "synapse 0.1.x"
    delivery = "Unix socket and authenticated TCP/TLS"
    preserves = [
        ref.invariant("synapse_domain_split"),
        ref.invariant("workspace_doc_isolation"),
        ref.invariant("engram_pre_retrieval_filter"),
    ]
}

# ==============================================================================
# State (engram-owned dual-scope Documents)
# ==============================================================================

mounted_documents = ael.State(ref.component("engram"), "mounted_documents") {
    title = "Always-Accessible Mounted Directories"
    statement = "Global, cross-workspace Markdown directories mounted into engramd and accessible at all times over Synapse."
    form = "store"
    persistence = "disk"
    access = "owner_only"
    preserves = [ref.invariant("synapse_domain_split")]
}

workspace_documents = ael.State(ref.component("engram"), "workspace_documents") {
    title = "Workspace-Specific Documents"
    statement = "Documents scoped to a single workspace with Multica-style hierarchy, visibility isolation, and lifecycle, owned by engramd and exposed over Synapse."
    form = "store"
    persistence = "disk"
    access = "owner_only"
    preserves = [ref.invariant("synapse_domain_split"), ref.invariant("workspace_doc_isolation")]
}

external_harness = ael.Interface("external_harness") {
    title = "External Harness Contract"
    statement = "Uniform trait/protocol seam connecting external agent harnesses (and deferred heme) into somad without exposing daemon internals."
    mechanism = "plugin"
    compatibility = "unstable (pre-1.0)"
    preserves = [
        ref.invariant("worktree_and_harness_isolation"),
        ref.invariant("per_bot_provider_override_isolation"),
    ]
}

tracker_provider_protocol = ael.Interface("tracker_provider_protocol") {
    title = "Common Tracker Provider Protocol"
    statement = "Normalized task, comment, status, relation, and capability-negotiation contract shared by compiled crates/soma-trackers adapters and Stage 2 out-of-process stdio plugins (`crates/synapse/schema/tracker-provider-frame.schema.json`, ADR-0010)."
    mechanism = "plugin"
    compatibility = "synapse 0.1.x"
    delivery = "In-process Rust trait and Synapse 4-byte BE UTF-8 JSON stdio framing"
    preserves = [
        ref.invariant("tracker_secret_hygiene"),
        ref.invariant("tracker_untrusted_external_taint"),
    ]
}

# ==============================================================================
# Invariants
# ==============================================================================

unsafe_code_forbidden = ael.Invariant("unsafe_code_forbidden") {
    title = "No unsafe Rust code"
    statement = "All Rust workspace crates forbid unsafe code via `[workspace.lints.rust] unsafe_code = \"forbid\"` (ADR-0001)."
    category = "safety"
    scope = [
        ref.component("synapse"),
        ref.component("soma_trackers"),
        ref.component("somad"),
        ref.component("engram"),
        ref.component("soma_client"),
        ref.component("engram_client"),
        ref.component("heme"),
        ref.component("soma_desktop"),
        ref.component("soma_desktop_ui"),
        ref.component("soma_tui"),
    ]
}

synapse_domain_split = ael.Invariant("synapse_domain_split") {
    title = "Clean somad vs. engram wire ownership"
    statement = "Live orchestration belongs exclusively to somad (synapse_somad); durable Markdown memory, recall, priming, and dual-scope Documents belong exclusively to engramd (synapse_engram) (ADR-0003, ADR-0005)."
    category = "consistency"
    scope = [
        ref.interface("synapse_somad"),
        ref.interface("synapse_engram"),
        ref.component("somad"),
        ref.component("engram"),
    ]
}

workspace_doc_isolation = ael.Invariant("workspace_doc_isolation") {
    title = "Workspace document visibility isolation"
    statement = "Workspace-specific documents are strictly scoped to their owning workspace while mounted directories remain globally readable across authorized workspaces (ADR-0005)."
    category = "consistency"
    scope = [
        ref.component("engram"),
        ref.interface("synapse_engram"),
        ref.component("engram").state("workspace_documents"),
        ref.component("engram").state("mounted_documents"),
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

narrowest_writeback_and_promotion_gate = ael.Invariant("narrowest_writeback_and_promotion_gate") {
    title = "Narrowest write-back and promotion gate"
    statement = "Auto-capture binds server audience into agent_mind; widening, mandatory publish gates, and low-integrity promotions require ApprovalAttestation; secrets and peer_tainted writes fail closed."
    category = "security"
    scope = [ref.component("somad"), ref.component("engram")]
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

per_audience_consolidation = ael.Invariant("per_audience_consolidation") {
    title = "Per-audience consolidation isolation"
    statement = "Dreaming partitions strictly by (vault_id, audience_hash) and propagates joined taint labels and derived_from references."
    category = "consistency"
    scope = [ref.component("engram")]
}

early_turn_priming_degradation = ael.Invariant("early_turn_priming_degradation") {
    title = "Early-turn priming degradation without stale fallback"
    statement = "Offline or timed-out engram priming degrades within a single monotonic deadline, logs a warning, never substitutes stale memories, and fails closed on security or protocol errors."
    category = "safety"
    scope = [ref.component("somad")]
}

worktree_and_harness_isolation = ael.Invariant("worktree_and_harness_isolation") {
    title = "Worktree and harness execution isolation"
    statement = "Parallel worktree runs never share a working tree, daemon state_dir paths are rejected as project repo locators, child environments are scrubbed, and process groups are terminated without unsafe code."
    category = "security"
    scope = [ref.component("somad"), ref.interface("external_harness")]
}

per_bot_provider_override_isolation = ael.Invariant("per_bot_provider_override_isolation") {
    title = "Isolated direct-argv per-bot provider overrides with redacted owner-only mutation"
    statement = "Per-bot provider overrides layer Global -> Profile -> Per-bot cleanly, spawn via direct argv without shell interpolation, reject relative paths containing separators and forbidden env keys, fingerprint provider overrides on session resume, redact env values from wire/WAL/logs/diagnostics, persist somad.toml at mode 0600, and restrict Synapse reads/mutations to LocalUnixOwner humans holding owner or direct approve authority."
    category = "security"
    scope = [ref.component("somad"), ref.interface("synapse_somad"), ref.interface("external_harness")]
}

profiles_spaces_isolation_and_privilege_split = ael.Invariant("profiles_spaces_isolation_and_privilege_split") {
    aliases = ["ADR-0012", "SOMA-SPEC-PROFILES-SPACES"]
    title = "Profile vault ceiling narrowing, zero-authz Spaces, and layout/execution privilege split"
    statement = "Profiles monotonically narrow Vault permissions via ProfileVaultCeiling(P, v) (omitted Vaults fail closed to empty); Space membership grants zero Circle/Vault/dispatch authority; profile_layout:write is strictly separated from Profile isolation fields, execution overrides (local-human circle:owner only), and task/project dispatch; Team Leads expose zero personal worker slots and hidden context-gapped InternalRoutingThread sessions with independent 5-layer harness/model overrides."
    category = "security"
    scope = [ref.component("somad"), ref.component("synapse"), ref.component("soma_client")]
}

group_chat_pairing_isolation_and_narrowing = ael.Invariant("group_chat_pairing_isolation_and_narrowing") {
    aliases = ["ADR-0013", "SOMA-SPEC-PAIRING-CHAT"]
    title = "Pairing Mode full-roster OBO, four-channel narrowing isolation, and atomic room WAL"
    statement = "GroupRoom turns compute full durable non-revoked human viewer roster V(R) = M_humans(R) ∪ O_live(R) (empty fails closed); mid-session narrowing inverts HarnessSessionBinding::can_resume to V_now ⊆ conf_audience, isolates sandbox cwd by audience_hash, defaults history_visibility to from_join, cancels narrowed active/queued turns, suppresses peer_tainted auto-capture, and enforces subset recall ({owen, maya} recalled only by subsets, omitted for {owen, maya, leo}); Interrupt/Steer/Queue commit turn, receipt, and companion room events atomically in one synced WAL line; RoomPresence is ephemeral zero-fsync (<= 8s TTL); approvals require local humans bound to (payload_sha256, policy_generation, roster_revision)."
    category = "security"
    scope = [
        ref.component("somad"),
        ref.component("engram"),
        ref.component("synapse"),
        ref.component("soma_client"),
    ]
}

tracker_obo_monotonic_intersection = ael.Invariant("tracker_obo_monotonic_intersection") {
    aliases = ["INV-TRACKER-OBO"]
    title = "Monotonic OBO tracker permission intersection (INV-TRACKER-OBO)"
    statement = "Effective external tracker permissions never exceed actor ∩ delegators ∩ viewers ∩ workspace ∩ peer_ceiling ∩ credential_ceiling (PeerTls defaults to empty; bot outbound tracker mutations require EffectiveTier >= act) before loading credentials or issuing upstream requests (INV-TRACKER-OBO, ADR-0010)."
    category = "security"
    scope = [ref.component("somad"), ref.interface("synapse_somad")]
}

tracker_secret_hygiene = ael.Invariant("tracker_secret_hygiene") {
    aliases = ["INV-TRACKER-SECRET-HYGIENE"]
    title = "Tracker credential confinement, env scrubbing, and log redaction (INV-TRACKER-SECRET-HYGIENE)"
    statement = "somad.toml stores zero inline tracker secrets (0600 owner-only files or OS Keychain references only), child coding harnesses never inherit tracker tokens, stdio plugins receive credentials only over stdin init frames (never CLI argv), and redact_secrets scrubs ghp_/ghs_/gho_/ghu_/github_pat_/glpat-/gloas-/gldt- and loaded secret values from logs, WAL events, and errors (INV-TRACKER-SECRET-HYGIENE, ADR-0010)."
    category = "security"
    scope = [
        ref.component("somad"),
        ref.component("soma_trackers"),
        ref.interface("tracker_provider_protocol"),
    ]
}

tracker_untrusted_external_taint = ael.Invariant("tracker_untrusted_external_taint") {
    aliases = ["INV-TRACKER-UNTRUSTED-TAINT"]
    title = "Inbound external tracker T4UntrustedExternal quarantine (INV-TRACKER-UNTRUSTED-TAINT)"
    statement = "Inbound external tracker issues, comments, and transitions from unmapped or unauthorized external authors are stamped IntegrityTier::T4UntrustedExternal, never auto-start agent runs or satisfy human approvals, and monotonically taint human-dispatched turns via TaintLabel::observe_input so Engram blocks unapproved shared-mind or skill promotions (INV-TRACKER-UNTRUSTED-TAINT, ADR-0010)."
    category = "security"
    scope = [
        ref.component("somad"),
        ref.interface("tracker_provider_protocol"),
    ]
}

shared_terminology_obo_and_priming_isolation = ael.Invariant("shared_terminology_obo_and_priming_isolation") {
    title = "Shared terminology and lightweight ontology OBO admission, bilateral edge safety, write gate, and inert priming isolation"
    statement = "engramd exclusively owns shared terminology and its glass-box lightweight ontology stored as +++ TOML Markdown inside eligible Vaults (excluding agent_mind), requires ScopedRequest with Ed25519-signed ScopeAssertion and pre-resolution admit_record (plus review-only admit_candidate_for_review), enforces bilateral pre-traversal admit_ontology_edge over effective winners V_eff with zero existence oracles and cycle-safe bounded traversal, resolves deterministic GlossaryTier precedence, enforces evaluate_terminology_write_gate (binding ontology fields into payload_sha256 and secret scanning) against secrets/PeerTainted/unapproved low-integrity writes, and bounds inert XML-escaped <terminology> 1-hop auto-priming (folding neighbor taint) under PrimeBudget.terminology and 150ms deadline (ADR-0015)."
    category = "security"
    aliases = ["INV-TERM-01", "INV-TERM-02", "INV-TERM-03", "INV-TERM-04", "INV-TERM-05", "INV-TERM-06", "INV-TERM-07", "INV-TERM-08"]
    scope = [
        ref.component("synapse"),
        ref.component("engram"),
        ref.component("somad"),
        ref.interface("synapse_engram"),
        ref.interface("synapse_somad"),
    ]
}

# ==============================================================================
# Decisions
# ==============================================================================

run_observability = ael.Decision("run_observability") {
    title = "Soma Node owns structured run traces"
    statement = "Redact before persistence and streaming. Serve the waterfall, payload pages and search over Synapse under the same live audience restrictions."
    rationale = "ADR-0014 keeps replay and usage consistent across clients and prevents hidden work from leaking through derived views."
    rejected_alternatives = {
        client_log_parsing = "Bounded scrollback cannot recover full-run timing or enforce source access."
    }
    governs = [
        ref.interface("external_harness"),
        ref.component("somad"),
        ref.interface("synapse_somad"),
        ref.component("soma_client"),
        ref.component("soma_desktop"),
        ref.component("soma_desktop_ui"),
        ref.component("soma_tui"),
    ]
}

synapse_wire_ownership = ael.Decision("synapse_wire_ownership") {
    title = "Split Synapse wire ownership between somad and engram"
    statement = "Expose all client-facing capabilities over Synapse, cleanly partitioned between somad (live orchestration) and engramd (durable memory, recall, priming, docs)."
    rationale = "See ADR-0003, ADR-0004, ADR-0005, ADR-0009, ADR-0012, ADR-0013, and ADR-0015."
    rejected_alternatives = {
        monolithic_daemon = "Couples durable Markdown memory indexing and priming lifecycle directly to live orchestration restarts and locks."
    }
    governs = [
        ref.component("synapse"),
        ref.component("somad"),
        ref.component("engram"),
        ref.component("soma_client"),
        ref.component("engram_client"),
        ref.interface("synapse_somad"),
        ref.interface("synapse_engram"),
    ]
}

client_sdk_boundary = ael.Decision("client_sdk_boundary") {
    title = "Clients depend only on soma-client and Synapse"
    statement = "apps/desktop (soma-desktop), apps/tui (soma-tui), and apps/raybot consume soma-client and/or Synapse wire contracts and never depend on somad, engram, or harness internals."
    rationale = "See ADR-0003 and ADR-0004."
    rejected_alternatives = {
        in_process_daemon_link = "Lets GUI/TUI apps reach into somad state directly, breaking remote multi-host federation and client replaceability."
    }
    governs = [
        ref.component("clients"),
        ref.component("soma_desktop"),
        ref.component("soma_desktop_ui"),
        ref.component("soma_tui"),
        ref.component("raybot"),
        ref.component("soma_client"),
        ref.component("synapse"),
    ]
}

somad_engram_isolation = ael.Decision("somad_engram_isolation") {
    title = "somad talks to engram only via engram-client"
    statement = "somad communicates with engramd exclusively through the engram-client Rust SDK over Synapse."
    rationale = "See ADR-0003 and ADR-0005."
    rejected_alternatives = {
        direct_engram_crate_dep = "Allows somad to bypass Synapse contracts and couple directly to engram's on-disk Markdown store layout."
    }
    governs = [
        ref.component("somad"),
        ref.component("engram"),
        ref.component("engram_client"),
        ref.interface("synapse_engram"),
    ]
}

external_harness_boundary = ael.Decision("external_harness_boundary") {
    title = "External harnesses first behind a uniform contract"
    statement = "Wrap external harnesses behind the external_harness trait/protocol first; keep heme isolated until it plugs into somad through that same contract."
    rationale = "See ADR-0001 and ADR-0003."
    rejected_alternatives = {
        hardwire_heme_into_somad = "Locks somad's scheduler to heme internals and delays supporting Antigravity, Codex, Claude Code, OpenCode, and Mistral Vibe."
    }
    governs = [
        ref.component("heme"),
        ref.component("somad"),
        ref.interface("external_harness"),
    ]
}

obo_capability_envelope = ael.Decision("obo_capability_envelope") {
    title = "Single-owner authz split with signed ScopeAssertion envelope"
    statement = "somad exclusively owns principals, circles, bots, live viewers, and peers, and mints Ed25519-signed ScopeAssertions (TTL <= 60s); engramd exclusively owns vaults and enforces pre-retrieval index ceilings."
    rationale = "See ADR-0006, ADR-0009, ADR-0012, ADR-0013, and ADR-0015."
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

interoperable_tracker_boundary = ael.Decision("interoperable_tracker_boundary") {
    title = "Universal common tracker protocol in leaf soma-trackers crate hosted by somad"
    statement = "somad owns the canonical task projection, Sequence(u64) WAL, and Soma-native overlay while delegating external tracker synchronization to leaf crate crates/soma-trackers (compiled Built-in, GitHub, GitLab, and Redmine adapters in Stage 1 plus StdioTrackerProvider speaking tracker_provider_protocol in Stage 2)."
    rationale = "See ADR-0003, ADR-0006, ADR-0009, and ADR-0010."
    rejected_alternatives = {
        dedicated_tasks_daemon = "Splits single-WAL causality between issue transitions and somad runs, approvals, and inbox across two LogIds without Engram's graceful offline degradation."
        in_process_only_without_plugin_protocol = "Requires monorepo Rust changes and recompiling soma to integrate third-party or bespoke internal task trackers."
        out_of_process_only_for_all_trackers = "Forces universal first-party trackers (GitHub, GitLab, Redmine) through child-process IPC, cross-pipe secrets, and extra Soma.app helper binary signing."
    }
    governs = [
        ref.component("soma_trackers"),
        ref.component("somad"),
        ref.component("synapse"),
        ref.interface("tracker_provider_protocol"),
        ref.interface("synapse_somad"),
    ]
}

# ==============================================================================
# Bindings (ownership, code anchors, and verifiers)
# ==============================================================================

impl.Bind(ref.component("synapse")) {
    owns = [impl.glob("crates/synapse/src/**", purpose = "Synapse v0.1 wire protocol crate sources")]
    code = [
        impl.symbol("PROTOCOL_VERSION", purpose = "Canonical Synapse protocol version constant"),
        impl.symbol("WIRE_MAJOR", file = "crates/synapse/src/handshake.rs", purpose = "Synapse wire protocol major version"),
    ]
    verified_by = [
        impl.symbol("protocol_version_is_non_empty"),
        impl.file("crates/synapse/tests/conformance.rs", purpose = "Synapse v0.1 framing, replay, visibility, and schema conformance suite"),
    ]
}

impl.Bind(ref.component("somad")) {
    owns = [impl.glob("crates/somad/src/**", purpose = "somad library and soma binary sources")]
    code = [impl.symbol("SERVICE_NAME", purpose = "Canonical soma service identifier")]
    verified_by = [impl.symbol("service_name_matches_binary", file = "crates/somad/src/lib.rs")]
}

impl.Bind(ref.component("engram")) {
    owns = [impl.glob("crates/engram/src/**", purpose = "engram library and binary sources")]
    code = [impl.symbol("SERVICE_NAME", purpose = "Canonical engram service identifier")]
    verified_by = [impl.symbol("service_name_matches_binary", file = "crates/engram/src/lib.rs")]
}

impl.Bind(ref.component("soma_client")) {
    owns = [impl.glob("crates/soma-client/src/**", purpose = "soma-client SDK sources")]
    code = [impl.symbol("CLIENT_NAME", purpose = "Canonical soma-client identifier")]
    verified_by = [impl.symbol("client_name_matches_crate", file = "crates/soma-client/src/lib.rs")]
}

impl.Bind(ref.component("engram_client")) {
    owns = [impl.glob("crates/engram-client/src/**", purpose = "engram-client SDK sources")]
    code = [impl.symbol("CLIENT_NAME", purpose = "Canonical engram-client identifier")]
    verified_by = [impl.symbol("client_name_matches_crate", file = "crates/engram-client/src/lib.rs")]
}

impl.Bind(ref.component("heme")) {
    owns = [impl.glob("crates/heme/src/**", purpose = "heme harness crate sources")]
    code = [impl.symbol("HARNESS_NAME", purpose = "Canonical heme harness identifier")]
    verified_by = [impl.symbol("harness_name_matches_crate")]
}

impl.Bind(ref.component("soma_desktop")) {
    owns = [
        impl.glob("apps/desktop/src/**", purpose = "Soma Desktop GPUI client sources"),
        impl.glob("apps/desktop/build.rs", purpose = "Embeds macOS Info.plist bundle identifier for dev.odonckers.soma.desktop"),
    ]
    code = [impl.symbol("APP_NAME", file = "apps/desktop/src/main.rs", purpose = "Canonical soma-desktop binary identifier")]
    verified_by = [
        impl.symbol("app_name_matches_package", file = "apps/desktop/src/main.rs"),
        impl.symbol("parse_args_showcase_theme_and_width", file = "apps/desktop/src/main.rs"),
    ]
}

impl.Bind(ref.component("soma_desktop_ui")) {
    owns = [impl.glob("apps/desktop/src/ui/**", purpose = "Composable GPUI design-system primitives")]
    code = [impl.symbol("UiTheme", file = "apps/desktop/src/ui/theme.rs", purpose = "Shared theme palette and scale wrapper for UI primitives")]
    verified_by = [
        impl.symbol("ui_layer_smoke_exports_core_types", file = "apps/desktop/src/ui/mod.rs"),
        impl.symbol("semantic_tones_meet_text_contrast", file = "apps/desktop/src/ui/theme.rs"),
        impl.symbol("primary_and_secondary_button_contrast_passes", file = "apps/desktop/src/ui/button.rs"),
    ]
}

impl.Bind(ref.component("soma_tui")) {
    owns = [impl.glob("apps/tui/src/**", purpose = "Soma TUI Ratatui client sources")]
    code = [impl.symbol("APP_NAME", file = "apps/tui/src/main.rs", purpose = "Canonical soma-tui binary identifier")]
    verified_by = [impl.symbol("app_name_matches_package", file = "apps/tui/src/main.rs")]
}

impl.Bind(ref.component("raybot")) {
    owns = [
        impl.glob("apps/raybot/src/**", purpose = "Raybot Raycast extension sources and protocol client"),
        impl.glob("apps/raybot/scripts/**", purpose = "Protocol schema codegen script"),
    ]
    code = [impl.symbol("Connection", purpose = "Raybot daemon Unix socket wire connection")]
    verified_by = [
        impl.file("apps/raybot/test/botd.test.ts"),
        impl.file("apps/raybot/test/protocol.test.ts"),
    ]
}

impl.Bind(ref.invariant("unsafe_code_forbidden")) {
    verified_by = [impl.file("Cargo.toml", purpose = "Workspace lints forbid unsafe_code across all Rust members")]
}

impl.Bind(ref.invariant("obo_monotonic_intersection")) {
    verified_by = [
        impl.symbol("evaluate_effective_scope", file = "crates/somad/src/authz.rs"),
        impl.file("crates/somad/tests/authorization_and_topology.rs"),
        impl.symbol("intersect_vault_scope", file = "crates/engram/src/authz.rs"),
        impl.file("crates/engram/tests/security_and_authz.rs"),
    ]
}

impl.Bind(ref.invariant("human_only_approval_gate")) {
    verified_by = [
        impl.symbol("decide_approval", file = "crates/somad/src/authz.rs"),
        impl.file("crates/somad/tests/authorization_and_topology.rs"),
    ]
}

impl.Bind(ref.invariant("narrowest_writeback_and_promotion_gate")) {
    verified_by = [
        impl.symbol("evaluate_promotion_gate", file = "crates/somad/src/authz.rs"),
        impl.file("crates/somad/tests/authorization_and_topology.rs"),
        impl.symbol("evaluate_writeback_gate", file = "crates/engram/src/authz.rs"),
        impl.file("crates/engram/tests/security_and_authz.rs"),
    ]
}

impl.Bind(ref.invariant("hop_bound_and_no_worker_reset")) {
    verified_by = [
        impl.symbol("advance_hop_context", file = "crates/somad/src/authz.rs"),
        impl.file("crates/somad/tests/authorization_and_topology.rs"),
    ]
}

impl.Bind(ref.invariant("internal_bot_isolation")) {
    verified_by = [
        impl.symbol("check_internal_bot_route", file = "crates/somad/src/authz.rs"),
        impl.file("crates/somad/tests/authorization_and_topology.rs"),
    ]
}

impl.Bind(ref.invariant("bilateral_peer_attenuation")) {
    verified_by = [
        impl.symbol("evaluate_bilateral_peer_grant", file = "crates/somad/src/authz.rs"),
        impl.file("crates/somad/tests/authorization_and_topology.rs"),
    ]
}

impl.Bind(ref.invariant("atomic_revocation_fail_closed")) {
    verified_by = [
        impl.symbol("revoke_enrollment", file = "crates/somad/src/transport/peer_tls.rs"),
        impl.file("crates/somad/tests/wire_and_store.rs"),
        impl.symbol("invalidate_policy_generation", file = "crates/engram/src/authz.rs"),
        impl.file("crates/engram/tests/security_and_authz.rs"),
    ]
}

impl.Bind(ref.invariant("engram_pre_retrieval_filter")) {
    verified_by = [
        impl.symbol("admit_record", file = "crates/engram/src/authz.rs"),
        impl.file("crates/engram/tests/security_and_authz.rs"),
    ]
}

impl.Bind(ref.invariant("workspace_and_mount_confinement")) {
    verified_by = [
        impl.symbol("open_confined_mount_path", file = "crates/engram/src/store/docs.rs"),
        impl.file("crates/engram/tests/security_and_authz.rs"),
    ]
}

impl.Bind(ref.invariant("per_audience_consolidation")) {
    verified_by = [
        impl.symbol("run_dream_consolidation", file = "crates/engram/src/memory_model.rs"),
        impl.file("crates/engram/tests/security_and_authz.rs"),
    ]
}

impl.Bind(ref.component("ci_tooling")) {
    owns = [impl.glob("scripts/**", purpose = "CI boundary and documentation governance scripts")]
    code = [
        impl.symbol("check_metadata", file = "scripts/check_boundaries.py", purpose = "Cargo workspace dependency allowlist enforcement"),
        impl.symbol("validate_repo", file = "scripts/check_docs.py", purpose = "ADR frontmatter, supersession, living-spec, and anchor validator"),
    ]
    verified_by = [
        impl.file("scripts/test_check_boundaries.py", purpose = "Regression tests for allowed SDK edges, forbidden/aliased deps, build deps, and fail-closed unknown crates"),
        impl.file("scripts/test_check_docs.py", purpose = "Unit tests for ADR schema, bidirectional supersession, README indexing, and living-spec validation"),
    ]
}

impl.Bind(ref.interface("external_harness")) {
    code = [impl.symbol("HarnessAdapter", file = "crates/somad/src/harness/mod.rs", purpose = "Uniform external harness trait implemented by TOML-selectable adapters")]
    verified_by = [impl.file("crates/somad/tests/harness_worktree_priming.rs", purpose = "End-to-end tests for all 5 adapters, worktree isolation, and live engram priming")]
}

impl.Bind(ref.invariant("early_turn_priming_degradation")) {
    verified_by = [
        impl.symbol("prime_turn_context", file = "crates/somad/src/engram_bridge.rs"),
        impl.file("crates/somad/tests/harness_worktree_priming.rs"),
    ]
}

impl.Bind(ref.invariant("worktree_and_harness_isolation")) {
    verified_by = [
        impl.symbol("acquire_execution_workspace", file = "crates/somad/src/worktree.rs"),
        impl.symbol("dispatch_harness_turn", file = "crates/somad/src/harness/mod.rs"),
        impl.file("crates/somad/tests/harness_worktree_priming.rs"),
    ]
}

impl.Bind(ref.invariant("per_bot_provider_override_isolation")) {
    verified_by = [
        impl.symbol("validate_provider_override", file = "crates/somad/src/config.rs"),
        impl.symbol("resolve_bot_harness_profile", file = "crates/somad/src/config.rs"),
        impl.symbol("authorize_bot_harness_admin", file = "crates/somad/src/server.rs"),
        impl.file("crates/somad/tests/provider_overrides.rs"),
    ]
}

impl.Bind(ref.invariant("shared_terminology_obo_and_priming_isolation")) {
    verified_by = [
        impl.symbol("admit_candidate_for_review", file = "crates/engram/src/authz.rs"),
        impl.symbol("evaluate_terminology_write_gate", file = "crates/engram/src/authz.rs"),
        impl.symbol("norm_term_key", file = "crates/engram/src/store/terminology.rs"),
        impl.file("crates/engram/tests/terminology.rs"),
    ]
}

impl.Bind(ref.component("soma_trackers")) {
    owns = [impl.glob("crates/soma-trackers/src/**", purpose = "Leaf interoperable tracker protocol and Stage 1 adapters")]
    code = [
        impl.symbol("TrackerProvider", file = "crates/soma-trackers/src/lib.rs", purpose = "Universal common tracker provider trait"),
    ]
    verified_by = [
        impl.file("crates/soma-trackers/tests/adapters.rs", purpose = "Contract suite across Built-in, GitHub, GitLab, Redmine, and Plugin stub"),
    ]
}

impl.Bind(ref.interface("tracker_provider_protocol")) {
    code = [
        impl.symbol("TrackerProviderFrame", file = "crates/synapse/src/tracker.rs", purpose = "Common tracker provider wire frame contract"),
    ]
    verified_by = [
        impl.file("crates/synapse/schema/tracker-provider-frame.schema.json", purpose = "Checked-in Draft 2020-12 JSON Schema for tracker-provider-frame"),
    ]
}

impl.Bind(ref.invariant("tracker_obo_monotonic_intersection")) {
    verified_by = [
        impl.symbol("evaluate_effective_tracker_perms", file = "crates/somad/src/tracker_sync.rs"),
        impl.file("crates/somad/tests/interoperable_trackers.rs"),
    ]
}

impl.Bind(ref.invariant("tracker_secret_hygiene")) {
    verified_by = [
        impl.symbol("load_owner_only_secret_file", file = "crates/somad/src/tracker_secrets.rs"),
        impl.symbol("redact_secrets", file = "crates/somad/src/harness/mod.rs"),
        impl.file("crates/somad/tests/interoperable_trackers.rs"),
    ]
}

impl.Bind(ref.invariant("tracker_untrusted_external_taint")) {
    verified_by = [
        impl.symbol("classify_external_author", file = "crates/somad/src/tracker_sync.rs"),
        impl.symbol("fold_issue_taint", file = "crates/somad/src/tracker_sync.rs"),
        impl.file("crates/somad/tests/interoperable_trackers.rs"),
    ]
}

impl.Bind(ref.invariant("profiles_spaces_isolation_and_privilege_split")) {
    verified_by = [
        impl.symbol("validate_extension_capabilities", file = "crates/synapse/src/handshake.rs"),
        impl.symbol("CompiledPolicy::narrow_with_profile_ceiling", file = "crates/somad/src/authz.rs"),
        impl.symbol("resolve_scoped_bot_harness_profile", file = "crates/somad/src/config.rs"),
        impl.symbol("handle_request", file = "crates/somad/src/profiles_spaces.rs"),
        impl.file("crates/somad/tests/profiles_spaces.rs"),
    ]
}

impl.Bind(ref.invariant("group_chat_pairing_isolation_and_narrowing")) {
    verified_by = [
        impl.symbol("HarnessSessionBinding::can_resume", file = "crates/somad/src/harness/mod.rs"),
        impl.symbol("audience_hash", file = "crates/somad/src/group_room.rs"),
        impl.symbol("EventStore::commit_group_room_turn_with_events", file = "crates/somad/src/store.rs"),
        impl.file("crates/somad/tests/group_chat_pairing.rs"),
    ]
}
