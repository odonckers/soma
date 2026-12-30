#!/usr/bin/env bash
set -euo pipefail

# Packages Soma.app for macOS arm64 with bundled `soma` and `engram` helper binaries
# so first launch from Finder works with minimal PATH (no developer binaries required).

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${1:-$ROOT/target/bundle}"
PROFILE="${PROFILE:-debug}"
APP_DIR="$OUT_DIR/Soma.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RESOURCES_DIR="$APP_DIR/Contents/Resources"

echo "Building soma-desktop, soma, and engram ($PROFILE)..."
if [ "$PROFILE" = "release" ]; then
    cargo build --release -p soma-desktop -p somad -p engram --manifest-path "$ROOT/Cargo.toml"
    BIN_DIR="$ROOT/target/release"
else
    cargo build -p soma-desktop -p somad -p engram --manifest-path "$ROOT/Cargo.toml"
    BIN_DIR="$ROOT/target/debug"
fi

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$BIN_DIR/soma-desktop" "$MACOS_DIR/soma-desktop"
cp "$BIN_DIR/soma" "$MACOS_DIR/soma"
cp "$BIN_DIR/engram" "$MACOS_DIR/engram"
chmod +x "$MACOS_DIR/soma-desktop" "$MACOS_DIR/soma" "$MACOS_DIR/engram"

cat > "$APP_DIR/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>soma-desktop</string>
    <key>CFBundleIdentifier</key>
    <string>dev.soma.desktop</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Soma</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

echo "Packaged $APP_DIR"
ls -la "$MACOS_DIR"
