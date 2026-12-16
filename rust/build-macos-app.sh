#!/bin/sh
#
# Build the Kadex client for macOS: the release binary AND the Kadex.app bundle
# around it, in one command.
#
#     ./build-macos-app.sh            build both
#     ./build-macos-app.sh --open     ... and launch it
#
# WHY THIS EXISTS AT ALL, AND WHY IT IS ONE SCRIPT AND NOT TWO
#
# Run from a terminal, `kdx-gui` shows up in the Dock as "kdx-gui" with the
# generic executable icon, because on macOS the name and the icon of a running
# application come from the .app bundle around the binary and there was none.
# A bundle is four files in three directories, which is exactly the kind of
# thing somebody assembles by hand once and then forgets to redo.
#
# A STALE BUNDLE IS WORSE THAN NO BUNDLE. It launches, it looks right, and it
# silently runs yesterday's binary — the failure has no symptom until someone
# spends an afternoon on a bug they already fixed. So there is no "package"
# step to forget: this script compiles and packages, in that order, and the
# only way to get the binary through it is to get the bundle too.
#
# WHAT KEEPS IT CHEAP
#
# Nothing here is written unless its contents actually changed, so a second run
# on an unchanged tree copies nothing and leaves every mtime alone: cargo does
# nothing, `iconutil` does not run, and the bundle on disk is byte-identical to
# the one from the run before. `install_if_changed` is the whole of that rule.
#
# WHAT IS DELIBERATELY NOT HERE
#
# * No `codesign`. The linker already gives the binary an ad-hoc signature —
#   required on Apple Silicon — and `cp` preserves it, so the bundle launches.
#   Signing the BUNDLE would rewrite the executable inside it on every run,
#   which would make "did anything change?" undecidable and cost the paragraph
#   above. A distributable, notarised build is a different job with a different
#   script; this one is for the Dock on the machine that built it.
# * No hand-written version number. It is read out of kdx-gui/Cargo.toml, so
#   there is one place to change it and no way for the two to disagree.
# * No checked-in artwork. The icon is drawn by kdx-gui/examples/appicon.rs
#   with the same rasteriser and the same Theme the client paints its windows
#   with, and `iconutil` (which ships with macOS, so it is not a dependency)
#   packs it. The icon cannot drift from the client, because it is the client's
#   own code.

set -eu

here=$(cd -- "$(dirname -- "$0")" && pwd)
cd "$here"

if [ "$(uname -s)" != "Darwin" ]; then
    echo "build-macos-app.sh: macOS only (this is $(uname -s))." >&2
    echo "Elsewhere, 'cargo build --release -p kdx-gui' is the whole build." >&2
    exit 1
fi

OPEN=no
for a in "$@"; do
    case "$a" in
        --open) OPEN=yes ;;
        *) echo "build-macos-app.sh: unknown argument '$a'" >&2; exit 2 ;;
    esac
done

APP_NAME=Kadex
# Reverse-DNS for this application. NOT the vendor's: Haxial's own identifier
# would collide with a real KDX install and would be a claim to be their
# software, which this is not.
BUNDLE_ID=com.github.darktka.kadex
BIN=kdx-gui

# Respect CARGO_TARGET_DIR the way cargo does, so a shared target directory
# does not end up with the bundle in one place and the binary in another.
TARGET_DIR=${CARGO_TARGET_DIR:-$here/target}
WORK=$TARGET_DIR/appicon
APP=$TARGET_DIR/release/$APP_NAME.app

# The version, from the crate and only from the crate: the first `version =`
# line of the [package] table.
VERSION=$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' kdx-gui/Cargo.toml)
[ -n "$VERSION" ] || { echo "build-macos-app.sh: no version in kdx-gui/Cargo.toml" >&2; exit 1; }

mkdir -p "$WORK"
CHANGED=0

# Copy only when the destination is missing or different. Returns 0 when it
# wrote something, which is what every caller below tests.
install_if_changed() {
    if [ -f "$2" ] && cmp -s "$1" "$2"; then
        return 1
    fi
    mkdir -p "$(dirname -- "$2")"
    cp -- "$1" "$2"
    return 0
}

note() { printf '  %s\n' "$*"; }

# --- 1. the binary -----------------------------------------------------------
#
# First, and not last: the bundle is built around whatever this produces, so it
# cannot be older than it.

echo "==> cargo build --release -p $BIN"
cargo build --release -p "$BIN"

# --- 2. the artwork ----------------------------------------------------------
#
# Ten PNGs at six distinct sizes, drawn by the client's own rasteriser, then
# packed by iconutil. The stamp is over the PNGs' contents rather than their
# times, so re-running the example (which is fast and always happens) does not
# by itself re-run iconutil.

echo "==> icons"
ICONSET=$WORK/$APP_NAME.iconset
ICNS=$WORK/$APP_NAME.icns
cargo run --release -q -p "$BIN" --example appicon -- --iconset "$ICONSET" >/dev/null

STAMP=$WORK/iconset.sha256
NEW_STAMP=$(cat "$ICONSET"/*.png | shasum -a 256 | cut -d' ' -f1)
if [ ! -f "$ICNS" ] || [ ! -f "$STAMP" ] || [ "$NEW_STAMP" != "$(cat "$STAMP")" ]; then
    iconutil -c icns "$ICONSET" -o "$ICNS"
    printf '%s\n' "$NEW_STAMP" > "$STAMP"
    note "iconutil -> $(basename "$ICNS")"
else
    note "icons unchanged"
fi

# --- 3. the bundle -----------------------------------------------------------

echo "==> $APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

# Info.plist. NSMicrophoneUsageDescription is REQUIRED, not decoration: without
# it macOS does not merely refuse a bundled app the microphone, it refuses to
# *ask* — the call opens, the queue starts, and silence is captured for ever with
# no dialog and no error. Voice Controls then shows a working device and a level
# meter that never moves. The string is what a person is shown when they are
# asked, so it says where the audio goes.
#
# CFBundleName is what the Dock and the menu bar say, and it is the
# whole point of the exercise; NSHighResolutionCapable is the other half of it,
# because this client renders at the display's own scale factor (RasterSurface
# owns one `scale`, and app.rs sets it to the display's) and a bundle without
# the flag gets its 1x output stretched to 2x by the window server — every
# hairline bevel in the toolkit blurred, on the one machine that can show them.
TMP=$WORK/Info.plist.new
cat > "$TMP" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>$APP_NAME</string>
	<key>CFBundleIconFile</key>
	<string>$APP_NAME</string>
	<key>CFBundleIdentifier</key>
	<string>$BUNDLE_ID</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>$APP_NAME</string>
	<key>CFBundleDisplayName</key>
	<string>$APP_NAME</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$VERSION</string>
	<key>CFBundleVersion</key>
	<string>$VERSION</string>
	<key>CFBundleSignature</key>
	<string>????</string>
	<key>LSApplicationCategoryType</key>
	<string>public.app-category.social-networking</string>
	<key>LSMinimumSystemVersion</key>
	<string>10.13</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSHumanReadableCopyright</key>
	<string>Kadex: a clean-room client for the KDX and Hotline protocols. Not affiliated with Haxial.</string>
	<key>NSMicrophoneUsageDescription</key>
	<string>Kadex voice chat sends your microphone to the person you called, and to nobody else: a call is a direct connection between the two clients (protocol.md section 9), so it does not pass through a server.</string>
</dict>
</plist>
PLIST
if install_if_changed "$TMP" "$APP/Contents/Info.plist"; then
    CHANGED=1
    note "Info.plist ($VERSION)"
fi

# PkgInfo: eight bytes nobody has needed since Classic, and still the first
# thing some of the older Finder code paths look at. Free to be right.
printf 'APPL????' > "$WORK/PkgInfo.new"
if install_if_changed "$WORK/PkgInfo.new" "$APP/Contents/PkgInfo"; then
    CHANGED=1
    note "PkgInfo"
fi

if install_if_changed "$ICNS" "$APP/Contents/Resources/$APP_NAME.icns"; then
    CHANGED=1
    note "$APP_NAME.icns"
fi

# The executable is named Kadex, not kdx-gui: CFBundleExecutable has to match the
# file, and the process name a person sees in Activity Monitor and in a crash
# report comes from the file rather than from the plist.
if install_if_changed "$TARGET_DIR/release/$BIN" "$APP/Contents/MacOS/$APP_NAME"; then
    chmod +x "$APP/Contents/MacOS/$APP_NAME"
    CHANGED=1
    note "$APP_NAME (binary)"
fi

if [ "$CHANGED" = 1 ]; then
    # The Finder caches an app's icon against its bundle's modification date.
    # Touching the bundle is what makes a changed icon actually appear rather
    # than appearing on somebody else's machine next week.
    touch "$APP"
else
    note "bundle already current"
fi

echo
echo "$APP"
echo "  version $VERSION, identifier $BUNDLE_ID"
echo "  run it:  open '$APP'"

if [ "$OPEN" = yes ]; then
    open "$APP"
fi
