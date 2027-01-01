#!/usr/bin/env bash
set -euo pipefail

# Two-track deterministic verification harness for Soma (OOS-64).
#   Track A: Synapse wire-contract + multi-actor OBO + VisibilityRevoked smoke suite
#   Track B: Soma Desktop GPUI screenshots on Spaceman workspace 7 (no focus steal)
#            + optional --showcase auto-detect + Soma TUI PTY frame transcripts.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR=""
WORKSPACE_NUM="7"
SKIP_TRACK_A=0
SKIP_DESKTOP=0
SKIP_TUI=0
SKIP_SHOWCASE=0
NO_ENGRAM=0
WAIT_RENDER_SECS="${SOMA_VERIFY_RENDER_SECS:-1.6}"
SPACEMAN_CTL="/Applications/Spaceman.app/Contents/MacOS/spaceman"

usage() {
    cat <<'EOF'
Usage: scripts/verify_clients.sh [options]

Options:
  --out-dir <path>     Output directory for PNGs, transcripts, and summary.md
                       (default: target/verify-artifacts/<timestamp>)
  --workspace <num>    Spaceman workspace number for Soma Desktop (default: 7)
  --skip-track-a       Skip Track A protocol/OBO smoke suite
  --skip-desktop       Skip Soma Desktop GPUI capture pass
  --skip-tui           Skip Soma TUI PTY capture pass
  --skip-showcase      Skip optional --showcase auto-detected capture pass
  --no-engram          Skip spawning managed engram inside fixture daemon
  -h, --help           Show this help text
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --workspace) WORKSPACE_NUM="$2"; shift 2 ;;
        --skip-track-a) SKIP_TRACK_A=1; shift ;;
        --skip-desktop) SKIP_DESKTOP=1; shift ;;
        --skip-tui) SKIP_TUI=1; shift ;;
        --skip-showcase) SKIP_SHOWCASE=1; shift ;;
        --no-engram) NO_ENGRAM=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage; exit 2 ;;
    esac
done

if [ -z "$OUT_DIR" ]; then
    STAMP="$(date -u +%Y%m%d-%H%M%S)"
    mkdir -p "$ROOT/target/verify-artifacts"
    OUT_DIR="$(mktemp -d "$ROOT/target/verify-artifacts/${STAMP}.XXXXXX")"
fi
mkdir -p "$OUT_DIR"

# Short private socket root so macOS SUN_LEN (104 bytes) is never exceeded.
TMP_ROOT="$(mktemp -d /tmp/soma-v.XXXXXX)"
chmod 700 "$TMP_ROOT"
FIXTURE_STATE="$TMP_ROOT/state"
FIXTURE_SOCK="$FIXTURE_STATE/s.sock"
FIXTURE_LOG="$OUT_DIR/fixture-somad.log"
FIXTURE_FIFO="$TMP_ROOT/fixture.out"
mkfifo "$FIXTURE_FIFO"

FIXTURE_PID=""
DESKTOP_PID=""
TRACK_B_FAIL=0

cleanup() {
    if [ -n "$DESKTOP_PID" ] && kill -0 "$DESKTOP_PID" 2>/dev/null; then
        kill "$DESKTOP_PID" 2>/dev/null || true
        wait "$DESKTOP_PID" 2>/dev/null || true
    fi
    if [ -n "$FIXTURE_PID" ] && kill -0 "$FIXTURE_PID" 2>/dev/null; then
        kill "$FIXTURE_PID" 2>/dev/null || true
        wait "$FIXTURE_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT INT TERM

ENGRAM_ARGS=()
if [ "$NO_ENGRAM" -eq 1 ]; then
    ENGRAM_ARGS+=(--no-engram)
fi

echo "==> Building verification binaries..."
cargo build --manifest-path "$ROOT/Cargo.toml" -p somad --example verify_fixture
if [ "$NO_ENGRAM" -eq 0 ]; then
    cargo build --manifest-path "$ROOT/Cargo.toml" -p engram
fi
if [ "$SKIP_TUI" -eq 0 ]; then
    cargo build --manifest-path "$ROOT/Cargo.toml" -p soma-tui
fi
if [ "$SKIP_DESKTOP" -eq 0 ]; then
    cargo build --manifest-path "$ROOT/Cargo.toml" -p soma-desktop
fi

FIXTURE_BIN="$ROOT/target/debug/examples/verify_fixture"
ENGRAM_BIN_PATH="$ROOT/target/debug/engram"
DESKTOP_BIN="$ROOT/target/debug/soma-desktop"
TUI_BIN="$ROOT/target/debug/soma-tui"

ENGRAM_ENV=()
if [ "$NO_ENGRAM" -eq 0 ]; then
    ENGRAM_ENV=(ENGRAM_BIN="$ENGRAM_BIN_PATH")
fi

TRACK_A_STATUS="skipped"
TRACK_A_SUMMARY="skipped"
if [ "$SKIP_TRACK_A" -eq 0 ]; then
    echo "==> Running Track A: protocol, OBO, and VisibilityRevoked smoke suite..."
    if env ${ENGRAM_ENV[@]+"${ENGRAM_ENV[@]}"} "$FIXTURE_BIN" --mode smoke ${ENGRAM_ARGS[@]+"${ENGRAM_ARGS[@]}"} > "$OUT_DIR/track-a-smoke.txt" 2>&1; then
        TRACK_A_STATUS="PASS"
    else
        TRACK_A_STATUS="FAIL"
    fi
    cat "$OUT_DIR/track-a-smoke.txt"
    TRACK_A_SUMMARY="$(tail -n 1 "$OUT_DIR/track-a-smoke.txt" || true)"
    if [ "$TRACK_A_STATUS" = "FAIL" ]; then
        echo "Track A failed; aborting." >&2
        exit 1
    fi
fi

# Track B needs a live isolated fixture daemon.
if [ "$SKIP_DESKTOP" -eq 0 ] || [ "$SKIP_TUI" -eq 0 ]; then
    echo "==> Starting isolated fixture somad daemon..."
    env ${ENGRAM_ENV[@]+"${ENGRAM_ENV[@]}"} "$FIXTURE_BIN" --mode serve --state-dir "$FIXTURE_STATE" --socket "$FIXTURE_SOCK" ${ENGRAM_ARGS[@]+"${ENGRAM_ARGS[@]}"} \
        > "$FIXTURE_FIFO" 2> "$FIXTURE_LOG" &
    FIXTURE_PID=$!

    READY_LINE=""
    if ! IFS= read -r -t 15 READY_LINE < "$FIXTURE_FIFO"; then
        echo "fixture somad failed to print READY within 15s" >&2
        cat "$FIXTURE_LOG" >&2 || true
        exit 1
    fi
    # Keep draining stdout in the background? Not needed; verify_fixture only prints READY.
    echo "    $READY_LINE (pid=$FIXTURE_PID)"
fi

DESKTOP_ROWS=""
SHOWCASE_STATUS="skipped"

move_and_find_window() {
    local target_pid="$1"
    local target_ws="$2"
    python3 - "$target_pid" "$target_ws" "$SPACEMAN_CTL" <<'PY'
import json, subprocess, sys, time

pid = int(sys.argv[1])
target_ws = str(sys.argv[2])
spaceman_ctl = sys.argv[3]

def get_state():
    out = subprocess.check_output([spaceman_ctl, "ctl", "state"], text=True)
    return json.loads(out)

def find_cg_window_id(pid_val):
    # Query CoreGraphics via python/swift if available; fall back to Spaceman window id.
    try:
        script = f"""
import CoreGraphics
let opts: CGWindowListOption = [.optionAll]
if let list = CGWindowListCopyWindowInfo(opts, kCGNullWindowID) as? [[String: Any]] {{
    for w in list {{
        if let wp = w[kCGWindowOwnerPID as String] as? Int, wp == {pid_val},
           let layer = w[kCGWindowLayer as String] as? Int, layer == 0,
           let wid = w[kCGWindowNumber as String] as? Int {{
            print(wid)
            break
        }}
    }}
}}
"""
        out = subprocess.check_output(["swift", "-e", script], text=True, stderr=subprocess.DEVNULL).strip()
        if out.isdigit():
            return int(out)
    except Exception:
        pass
    return None

def find_spaceman_entry(state, cg_wid):
    # Strictly match this run's CGWindowID so parallel capture runs never collide.
    if cg_wid is None:
        return None, None, None
    for ws in state.get("workspaces", []):
        for w in ws.get("windows", []):
            wid = w.get("id")
            if wid == cg_wid:
                return ws.get("id"), wid, w.get("bundle_id", "")
    return None, None, None

deadline = time.time() + 12.0
cg_wid = None
ws_id = None
sp_wid = None
bundle_id = None
while time.time() < deadline:
    if cg_wid is None:
        cg_wid = find_cg_window_id(pid)
    try:
        state = get_state()
    except Exception:
        time.sleep(0.25)
        continue
    ws_id, sp_wid, bundle_id = find_spaceman_entry(state, cg_wid)
    if sp_wid is not None:
        break
    time.sleep(0.25)

if sp_wid is None:
    if cg_wid is not None:
        print(f"{cg_wid} unknown unknown")
        sys.exit(0)
    print("MISSING")
    sys.exit(1)

if str(ws_id) != target_ws and bundle_id:
    subprocess.run([spaceman_ctl, "ctl", "move-app", bundle_id, target_ws], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.35)
    state = get_state()
    ws_id, sp_wid, bundle_id = find_spaceman_entry(state, cg_wid)

capture_id = cg_wid if cg_wid is not None else sp_wid
print(f"{capture_id} {ws_id} {bundle_id}")
PY
}

capture_desktop_case() {
    local label="$1"
    local theme="$2"
    local width="$3"
    shift 3
    local extra_args=("$@")
    local png_path="$OUT_DIR/${label}.png"

    if [ ! -x "$SPACEMAN_CTL" ]; then
        echo "Spaceman ctl not found at $SPACEMAN_CTL; failing Desktop capture." >&2
        DESKTOP_ROWS="${DESKTOP_ROWS}| \`${label}.png\` | ${theme} | ${width} pt | - | failed | spaceman missing |\n"
        TRACK_B_FAIL=1
        return
    fi

    # Launch via a per-run temp .app bundle with LSUIElement=true and the host Spaceman
    # bundle identifier so initial spawn avoids Dock activation flash and routes to ws 7.
    # Note: gpui 0.2.2 overrides activationPolicy to Regular inside did_finish_launching;
    # see docs/development/verification.md for the post-merge capture-mode follow-up.
    local app_bundle="$TMP_ROOT/SomaVerify-${label}.app"
    local app_macos="$app_bundle/Contents/MacOS"
    rm -rf "$app_bundle"
    mkdir -p "$app_macos"
    ln -sf "$DESKTOP_BIN" "$app_macos/soma-desktop"
    cat > "$app_bundle/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>soma-desktop</string>
    <key>CFBundleIdentifier</key>
    <string>dev.odonckers.soma.desktop</string>
    <key>CFBundleName</key>
    <string>Soma</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

    "$app_macos/soma-desktop" --state-dir "$FIXTURE_STATE" --socket "$FIXTURE_SOCK" \
        --theme "$theme" --width "$width" ${extra_args[@]+"${extra_args[@]}"} \
        > "$OUT_DIR/${label}.log" 2>&1 &
    DESKTOP_PID=$!

    local info=""
    if ! info="$(move_and_find_window "$DESKTOP_PID" "$WORKSPACE_NUM")"; then
        echo "    [FAIL] $label: window not detected" >&2
        kill "$DESKTOP_PID" 2>/dev/null || true
        wait "$DESKTOP_PID" 2>/dev/null || true
        DESKTOP_PID=""
        DESKTOP_ROWS="${DESKTOP_ROWS}| \`${label}.png\` | ${theme} | ${width} pt | - | missing | window not detected |\n"
        TRACK_B_FAIL=1
        return
    fi

    local wid ws_id bid
    read -r wid ws_id bid <<< "$info"
    sleep "$WAIT_RENDER_SECS"

    # Re-verify workspace and retry capture briefly if macOS returns a blank cold frame.
    local focused_ws="unknown"
    local bytes="0"
    local dims="unknown"
    local attempt=1
    while [ "$attempt" -le 4 ]; do
        focused_ws="$(python3 -c 'import json,subprocess,sys; s=json.loads(subprocess.check_output([sys.argv[1],"ctl","state"],text=True)); print(s.get("focused",{}).get("workspace","unknown"))' "$SPACEMAN_CTL" 2>/dev/null || echo unknown)"
        if screencapture -x -o -l "$wid" "$png_path" 2>/dev/null && [ -s "$png_path" ]; then
            bytes="$(wc -c < "$png_path" | tr -d ' ')"
            if [ "$bytes" -ge 40000 ]; then
                break
            fi
        fi
        sleep 1.0
        if info="$(move_and_find_window "$DESKTOP_PID" "$WORKSPACE_NUM" 2>/dev/null)"; then
            read -r wid ws_id bid <<< "$info"
        fi
        attempt=$((attempt + 1))
    done

    if [ -s "$png_path" ]; then
        dims="$(sips -g pixelWidth -g pixelHeight "$png_path" 2>/dev/null | awk '/pixelWidth/{w=$2}/pixelHeight/{h=$2}END{if(w&&h)print w"x"h" px";else print "unknown"}')"
    fi

    if [ -s "$png_path" ] && [ "$bytes" -ge 40000 ] && [ "$ws_id" = "$WORKSPACE_NUM" ]; then
        echo "    [OK] $label.png (wid=$wid ws=$ws_id focused_ws=$focused_ws dims=$dims bytes=$bytes attempts=$attempt)"
        DESKTOP_ROWS="${DESKTOP_ROWS}| \`${label}.png\` | ${theme} | ${width} pt | ${dims} | ws ${ws_id} (focused: ${focused_ws}) | ${bytes} bytes |\n"
    elif [ -s "$png_path" ] && [ "$bytes" -ge 40000 ]; then
        echo "    [FAIL] $label.png captured on wrong workspace (ws=$ws_id expected=$WORKSPACE_NUM dims=$dims bytes=$bytes)" >&2
        DESKTOP_ROWS="${DESKTOP_ROWS}| \`${label}.png\` | ${theme} | ${width} pt | ${dims} | ws ${ws_id} (expected ${WORKSPACE_NUM}) | ${bytes} bytes (FAIL: workspace) |\n"
        TRACK_B_FAIL=1
    elif [ -s "$png_path" ]; then
        echo "    [FAIL] $label.png captured small/blank frame (wid=$wid ws=$ws_id focused_ws=$focused_ws dims=$dims bytes=$bytes)" >&2
        DESKTOP_ROWS="${DESKTOP_ROWS}| \`${label}.png\` | ${theme} | ${width} pt | ${dims} | ws ${ws_id} (focused: ${focused_ws}) | ${bytes} bytes (FAIL: blank) |\n"
        TRACK_B_FAIL=1
    else
        echo "    [FAIL] $label.png screencapture failed (wid=$wid ws=$ws_id)" >&2
        DESKTOP_ROWS="${DESKTOP_ROWS}| \`${label}.png\` | ${theme} | ${width} pt | - | ws ${ws_id} | screencapture failed |\n"
        TRACK_B_FAIL=1
    fi

    kill "$DESKTOP_PID" 2>/dev/null || true
    wait "$DESKTOP_PID" 2>/dev/null || true
    DESKTOP_PID=""
}

if [ "$SKIP_DESKTOP" -eq 0 ]; then
    echo "==> Capturing Soma Desktop GPUI viewports on Spaceman workspace $WORKSPACE_NUM..."
    for theme in light dark; do
        for width in 1440 1014 653 652; do
            capture_desktop_case "desktop-${theme}-${width}" "$theme" "$width"
        done
    done

    if [ "$SKIP_SHOWCASE" -eq 0 ]; then
        if python3 -c 'import sys; sys.exit(0 if b"--showcase" in open(sys.argv[1], "rb").read() else 1)' "$DESKTOP_BIN"; then
            echo "==> Detected --showcase flag; capturing Light & Dark showcase..."
            capture_desktop_case "desktop-showcase-light" "light" "1440" --showcase
            capture_desktop_case "desktop-showcase-dark" "dark" "1440" --showcase
            SHOWCASE_STATUS="captured"
        else
            echo "==> --showcase flag not present in soma-desktop binary; skipping gracefully."
            SHOWCASE_STATUS="skipped (flag not yet available in soma-desktop)"
        fi
    fi
fi

TUI_ROWS=""
if [ "$SKIP_TUI" -eq 0 ]; then
    echo "==> Capturing Soma TUI PTY transcripts..."
    for dims in 120x36 80x24 60x16; do
        cols="${dims%x*}"
        rows="${dims#*x}"
        ansi_out="$OUT_DIR/tui-${dims}.ansi"
        txt_out="$OUT_DIR/tui-${dims}.txt"
        python3 - "$TUI_BIN" "$FIXTURE_SOCK" "$cols" "$rows" "$ansi_out" "$txt_out" <<'PY'
import fcntl, os, pty, re, select, signal, struct, subprocess, sys, termios, time

tui_bin, sock, cols, rows, ansi_out, txt_out = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5], sys.argv[6]

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
env = os.environ.copy()
env.setdefault("TERM", "xterm-256color")

proc = subprocess.Popen(
    [tui_bin, "--unix", sock, "--host-label", "soma-fixture", "--account", "owner"],
    stdin=slave,
    stdout=slave,
    stderr=subprocess.DEVNULL,
    env=env,
    preexec_fn=os.setsid,
)
os.close(slave)

chunks = []
deadline = time.time() + 1.8
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        try:
            data = os.read(master, 65536)
            if not data:
                break
            chunks.append(data)
        except OSError:
            break

# Request graceful exit.
try:
    os.write(master, b"q")
except OSError:
    pass
time.sleep(0.25)
try:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        chunks.append(os.read(master, 65536))
except OSError:
    pass

try:
    proc.terminate()
    proc.wait(timeout=2)
except Exception:
    try:
        proc.kill()
    except Exception:
        pass
os.close(master)

raw = b"".join(chunks)
with open(ansi_out, "wb") as f:
    f.write(raw)

def render_ansi_to_grid(data: str, cols: int, rows: int) -> str:
    grid = [[" " for _ in range(cols)] for _ in range(rows)]
    r, c = 0, 0
    saved = (0, 0)
    i = 0
    n = len(data)
    while i < n:
        ch = data[i]
        if ch == "\x1b":
            if i + 1 < n and data[i + 1] == "[":
                j = i + 2
                while j < n and not ("@" <= data[j] <= "~"):
                    j += 1
                if j >= n:
                    break
                params = data[i + 2:j]
                cmd = data[j]
                i = j + 1
                nums = [int(p) if p.isdigit() else 0 for p in params.lstrip("?").split(";")] if params.lstrip("?") else []
                if cmd in ("H", "f"):
                    nr = (nums[0] if len(nums) >= 1 and nums[0] > 0 else 1) - 1
                    nc = (nums[1] if len(nums) >= 2 and nums[1] > 0 else 1) - 1
                    r = max(0, min(rows - 1, nr))
                    c = max(0, min(cols - 1, nc))
                elif cmd == "A":
                    r = max(0, r - (nums[0] if nums and nums[0] > 0 else 1))
                elif cmd == "B":
                    r = min(rows - 1, r + (nums[0] if nums and nums[0] > 0 else 1))
                elif cmd == "C":
                    c = min(cols - 1, c + (nums[0] if nums and nums[0] > 0 else 1))
                elif cmd == "D":
                    c = max(0, c - (nums[0] if nums and nums[0] > 0 else 1))
                elif cmd == "G":
                    c = max(0, min(cols - 1, (nums[0] if nums and nums[0] > 0 else 1) - 1))
                elif cmd == "J":
                    mode = nums[0] if nums else 0
                    if mode in (2, 3):
                        grid = [[" " for _ in range(cols)] for _ in range(rows)]
                elif cmd == "K":
                    mode = nums[0] if nums else 0
                    if mode == 0:
                        for cc in range(c, cols):
                            grid[r][cc] = " "
                    elif mode == 2:
                        for cc in range(cols):
                            grid[r][cc] = " "
                elif cmd == "s":
                    saved = (r, c)
                elif cmd == "u":
                    r, c = saved
                continue
            elif i + 1 < n and data[i + 1] == "]":
                end_bel = data.find("\x07", i + 2)
                end_st = data.find("\x1b\\", i + 2)
                ends = [p for p in (end_bel, end_st) if p != -1]
                if not ends:
                    break
                end = min(ends)
                i = end + (1 if end == end_bel else 2)
                continue
            else:
                i += 2
                continue
        elif ch == "\r":
            c = 0
        elif ch == "\n":
            r = min(rows - 1, r + 1)
        elif ch == "\b":
            c = max(0, c - 1)
        elif ch >= " ":
            if 0 <= r < rows and 0 <= c < cols:
                grid[r][c] = ch
            c += 1
            if c >= cols:
                c = cols - 1
        i += 1
    lines = ["".join(row).rstrip() for row in grid]
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines) + "\n"

text = render_ansi_to_grid(raw.decode("utf-8", errors="replace"), cols, rows)
with open(txt_out, "w", encoding="utf-8") as f:
    f.write(text)
PY
        bytes="$(wc -c < "$ansi_out" | tr -d ' ')"
        if [ "$bytes" -gt 0 ] && grep -q "soma-fixture" "$txt_out" && grep -q "ONLINE" "$txt_out"; then
            echo "    [OK] tui-${dims}.ansi / .txt (bytes=$bytes)"
            TUI_ROWS="${TUI_ROWS}| \`tui-${dims}.ansi\` / \`tui-${dims}.txt\` | ${cols}×${rows} | ${bytes} bytes (ONLINE) |\n"
        else
            echo "    [FAIL] tui-${dims} missing connected frame (bytes=$bytes)" >&2
            TUI_ROWS="${TUI_ROWS}| \`tui-${dims}.ansi\` / \`tui-${dims}.txt\` | ${cols}×${rows} | ${bytes} bytes (FAIL: not connected) |\n"
            TRACK_B_FAIL=1
        fi
    done
fi

SUMMARY_PATH="$OUT_DIR/summary.md"
cat > "$SUMMARY_PATH" <<EOF
# Soma Verification Harness Summary

- **Track A (Protocol / OBO / VisibilityRevoked):** ${TRACK_A_STATUS} — ${TRACK_A_SUMMARY}
- **Desktop Showcase (\`--showcase\`):** ${SHOWCASE_STATUS}
- **Spaceman Workspace Target:** ${WORKSPACE_NUM} (no focus steal)
- **Output Directory:** \`${OUT_DIR}\`

## Desktop GPUI Captures

| Artifact | Theme | Requested Width | Actual Pixels | Workspace | Size / Status |
| --- | --- | --- | --- | --- | --- |
$(printf '%b' "${DESKTOP_ROWS:-| none | - | - | - | - | skipped |\n}")

## TUI PTY Transcripts

| Artifacts | Size | ANSI Bytes |
| --- | --- | --- |
$(printf '%b' "${TUI_ROWS:-| none | - | skipped |\n}")
EOF

echo "==> Done. Manifest written to $SUMMARY_PATH"
if [ "$TRACK_B_FAIL" -ne 0 ]; then
    echo "Track B verification failed (one or more required captures failed)." >&2
    exit 1
fi
