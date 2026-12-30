import ael.change
import ael.ref

change.Change("interoperable_trackers_stage0") {
    title = "Stage 0 interoperable task trackers governance before Stage 1 Rust verifiers"
    statement = "Declare crates/soma-trackers, tracker_provider_protocol, and the three ADR-0010 tracker security invariants in .ael/system.k ahead of Stage 1 Rust runtime implementation."
    rationale = "ADR-0010 lands governance, crate boundaries, and living specifications first (OOS-33) without Rust runtime code; Stage 1 binds concrete Rust verifiers for INV-TRACKER-OBO, INV-TRACKER-SECRET-HYGIENE, and INV-TRACKER-UNTRUSTED-TAINT and deletes this Change."
    base = "main"
    motivated_by = [ref.decision("interoperable_tracker_boundary")]
    waivers = [
        change.Waiver {
            rule = "lint/unverified-invariant"
            scope = [
                ref.invariant("tracker_obo_monotonic_intersection"),
                ref.invariant("tracker_secret_hygiene"),
                ref.invariant("tracker_untrusted_external_taint"),
            ]
            reason = "Stage 0 (OOS-33) is docs, AEL, and boundary config only per ADR-0010; Stage 1 Rust implementation binds concrete authz, secret-hygiene, and inbound-taint verifiers and deletes this waiver."
        }
    ]
}
