# Deterministic Verification Harness

Soma uses a one-command, two-track verification harness so every Desktop, TUI, and protocol PR attaches repeatable runtime proof instead of ad-hoc screenshots.

## Tracks

1. **Track A — Fixture `somad` & Protocol/Security Smoke Suite** (`crates/somad/examples/verify_fixture.rs`):
   - Boots an isolated temp-dir `somad` (with managed `engram` when available unless `--no-engram`) seeded with a canonical multi-Profile, multi-Space dataset:
     - 2 Profiles (`Work` / `WK`, `Personal` / `PR`) with distinct Spaces (`Acme Core` / `AC`, `Platform Ops` / `PO`, `Home Lab` / `HL`) and non-color cues.
     - Node-grouped sidebar with collapsible Team Folder (`Soma Core`: Lead `Clara` pinned first + workers `Kit`, `Vex`), standalone bot `Hearth`, private bot `Shadow`, and an offline peer marker (`studio-offline`).
     - Active-Profile Favorites (`clara@soma-fixture`, `hearth@soma-fixture`), tasks in concurrency slots (`in_progress` and `waiting`), a pending approval in Inbox, an inline routing receipt, and a seeded `GroupRoom`.
   - Verifies live Unix socket Synapse RPCs, multi-actor OBO + Profile `vault_ceiling` narrowing, private-bot isolation, and `ResyncReason::VisibilityRevoked` broadcast on `GroupRoom` member removal.

2. **Track B — Visual Capture Harness** (`scripts/verify_clients.sh`):
   - Starts the same isolated fixture daemon and cleanly tears it down on exit.
   - Launches `soma-desktop` via its existing CLI flags (`--state-dir`, `--socket`, `--theme light|dark`, `--width ...`) across canonical viewports (`1440`, `1014`, `653`, `652` pt in Light and Dark).
   - Moves the window to **Spaceman workspace 7** without `--follow` (never steals focus) using `/Applications/Spaceman.app/Contents/MacOS/spaceman ctl` and captures each window PNG via `screencapture -x -o -l <window_id>`.
   - Auto-detects `--showcase` in `soma-desktop` and captures Light/Dark showcase PNGs when present (skips gracefully when unavailable).
   - Runs `soma-tui` inside a deterministic PTY across `120×36`, `80×24`, and `60×16`, saving both raw `.ansi` and escape-stripped `.txt` frame transcripts.
   - Writes all artifacts and a `summary.md` manifest into the output directory.

## Commands

Run the full two-track harness on macOS:

```bash
chmod +x scripts/verify_clients.sh
scripts/verify_clients.sh
```

Run Track A alone (Linux or macOS, headless CI-friendly):

```bash
cargo run -p somad --example verify_fixture -- --mode smoke --no-engram
```

Serve the canonical fixture daemon for manual inspection:

```bash
cargo build -p engram
cargo build -p somad --example verify_fixture
ENGRAM_BIN="$PWD/target/debug/engram" cargo run -p somad --example verify_fixture -- --mode serve --state-dir /tmp/soma-fixture --socket /tmp/soma-fixture/somad.sock
```

Common flags for `scripts/verify_clients.sh`:

- `--out-dir <path>`: target directory for PNGs, transcripts, and `summary.md`.
- `--workspace <num>`: Spaceman workspace number (default: `7`).
- `--skip-track-a`, `--skip-desktop`, `--skip-tui`, `--skip-showcase`: skip individual phases.
- `--no-engram`: skip spawning managed `engram` inside the fixture daemon.

## Headless Capture Evaluation (`gpui_headless` vs Parallel Fallback)

Evaluated against our pinned `gpui = "0.2.2"` and `rust-version = "1.99"`:

- `gpui_headless = "0.1.0"` requires `gpui = "0.3"` and `gpui_platform = "0.3"` (incompatible with `gpui 0.2.2`).
- `gpui_remote = "0.1.1"` requires `gpui = "0.3"`, `gpui_platform = "0.3"`, `gpui_renderer_wgpu = "0.3"`, and `rust-version = "1.100"`.
- In `gpui 0.2.2`, `platform/mac/platform.rs` (`did_finish_launching`) unconditionally calls `app.setActivationPolicy_(NSApplicationActivationPolicyRegular)` right before invoking the `Application::run` callback.

Current parallel-safe fallback in `scripts/verify_clients.sh`:

- Launches `soma-desktop` through a per-run temp `.app` bundle with `LSUIElement = true` and `CFBundleIdentifier = dev.odonckers.soma.desktop` (prevents Dock activation flash on spawn and matches the host Spaceman workspace-7 rule).
- Matches windows strictly by per-PID `CGWindowID` (`kCGWindowOwnerPID == $DESKTOP_PID`) so concurrent capture runs never grab another run's window.

Follow-up after Clara's `apps/desktop/src/app.rs` refactor merges:

- Either upgrade to `gpui 0.3` (unlocking `gpui_headless` offscreen RGBA/PNG rendering), **or**
- Add an explicit post-`did_finish_launching` `NSApplicationActivationPolicyAccessory` call under a tightly scoped `capture_mode` (note: workspace `Cargo.toml` sets `unsafe_code = "forbid"`, so it requires an explicit decision/allowance if implemented via AppKit/Obj-C).

