# Formal & Property-Based Verification

Soma uses two complementary, always-enforced verification layers for its core security kernel:

1. **Bounded Model Checking (`Kani` / CBMC):** Exhaustively verifies the pure, allocation-free decision kernel in `crates/synapse/src/security_kernel.rs` and replay/credit primitives in `crates/synapse/src/replay.rs` across all symbolic inputs within bounded state spaces.
2. **Property-Based Fuzz Testing (`proptest`):** Exercises the real production crates (`synapse`, `somad`, `engram`, `soma-client`) across randomized topologies, delegation chains, `GroupRoom` roster mutations, taint attenuation traces, and `VisibilityRevoked` epoch interleavings on every `cargo test` run.

## Architecture: Single Source of Truth

Hosting the pure decision primitives in `crates/synapse/src/security_kernel.rs` (zero FFI, zero `unsafe`, zero heap allocations) ensures:

- **Zero shadow models:** `somad`, `engram`, and `soma-client` call the exact `synapse::security_kernel` functions proven by `cargo kani -p synapse`.
- **Fast CBMC verification:** `synapse` has no `ring` / `aws-lc-rs` C/ASM FFI or `HashMap` SipHash state, keeping proof runs fast in both local development and CI.

## Verified Invariant Families

1. **Deny-by-default Circles/Vaults policy evaluation**
   - `VaultPermSet::normalize` is idempotent, enforces `prime => read`, clamps `read_only => {read, prime}`, and strips `admin` before expansion when `!allow_admin`.
   - `validate_and_expand_circle_dag_u16` rejects cycles (including self-loops) and enforces `MAX_CIRCLE_DAG_DEPTH = 8`, with monotonic narrowing on edge removal.
   - Unknown actors/vaults and empty viewer sets fail closed to `EMPTY`.
2. **On-Behalf-Of (`actor ∩ delegator ∩ viewer`) intersection**
   - Effective vault permissions and capability tiers are strictly bounded by every participant, workspace ceiling, peer ceiling, and profile gate.
   - `Norm` is a lattice homomorphism over intersection; intersection is associative, commutative, and idempotent.
   - `narrow_audience_mask` is strictly monotonic and never resurrects from `0` (empty audience).
3. **`GroupRoom` 4-channel narrowing & oracle-free scope summary**
   - Adding a viewer never widens effective tier or vaults.
   - Channel A (`can_resume_session_kernel`), Channel B (`is_turn_visible_with_history_mode_kernel`), Channel C (`should_cancel_turn_on_join_kernel`, `should_cancel_turn_on_member_remove_kernel`), and Channel D (`must_reset_standing_hash_kernel`) fence stale/widened state.
   - `excluded_caller_vaults_mask` never leaks vaults the caller cannot already read or that are already effective in the room.
4. **`VisibilityRevoked` monotonic epoch fencing & replay**
   - `advance_epoch_floor` and `admit_scoped_epoch` reject stale generations, offline fail-closed states, and unfresh issuers.
   - `bump_revocation_fence_epoch` uses checked arithmetic (`u64::MAX` returns `None` to latch fail-closed instead of wrapping to `0`).
   - `admit_in_flight_epoch` rejects both stale RPCs and stale `PendingSubscribe` acks (preventing `EarlySubFrame` resurrection).
   - `check_and_advance_host_generation` and `admit_selection_generation` reject regressions monotonically.
   - `evaluate_server_resume` checks visibility before inspecting sequence numbers (no sequence-oracle leak).
   - `CreditWindow::grant` rejects `u32` overflow without mutating state.

## Running `proptest`

`proptest` suites run automatically as part of `cargo test`:

```sh
cargo test -p synapse --test proptest_kernel
cargo test -p somad --test proptest_security_kernel
cargo test -p engram --test proptest_authz_kernel
cargo test -p soma-client --test proptest_revocation_fencing
```

Override the case count locally when stress-testing:

```sh
PROPTEST_CASES=1024 cargo test -p synapse --test proptest_kernel
```

If a property fails, `proptest` prints the minimal shrinking counterexample and persists its seed under `proptest-regressions/` so the failure replays deterministically.

## Running `Kani`

### Install locally

```sh
cargo install --locked kani-verifier --version 0.69.0
cargo kani setup
```

### Run proofs

```sh
cargo kani -p synapse
```

To run a single proof harness while iterating:

```sh
cargo kani -p synapse --harness proof_client_revocation_fence_no_wrap_and_rejects_stale_rpc_and_subscribe
```

### CI

The `Kani Formal Verification` job in `.github/workflows/ci.yml` runs `cargo kani --package synapse` on every push and pull request to `main` via `model-checking/kani-github-action@v1` pinned to `kani-version: "0.69.0"`.

## Workspace Lint Configuration

Root `Cargo.toml` declares `unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }` under `[workspace.lints.rust]` so `#[cfg(kani)]` modules pass `cargo clippy --all-targets -- -D warnings` cleanly without disabling `unexpected_cfgs` checks.
