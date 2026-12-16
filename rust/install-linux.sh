#!/bin/sh
#
# Build the Kadex client on Linux and put it where a desktop can find it: the
# release binary, the icon at six sizes, and a .desktop entry.
#
#     ./install-linux.sh              build and install into ~/.local
#     ./install-linux.sh --prefix DIR ... somewhere else
#     ./install-linux.sh --uninstall  take it all out again
#     ./install-linux.sh --check      only report what the environment can do
#
# WHY THIS EXISTS, AND WHY IT IS NOT build-macos-app.sh
#
# `cargo build` gives you a binary at target/release/kdx-gui. Run it and the
# window opens and everything works — but the application has no name in the
# task switcher, no icon in the launcher, and no entry in any menu, because on
# a freedesktop system those three come from a .desktop file and an icon theme
# and there is none. That is the same problem build-macos-app.sh solves with a
# bundle, and none of the same mechanism: macOS reads a directory, Linux reads
# an index.
#
# It is a separate script rather than a branch inside that one because almost
# nothing is shared. `iconutil` and `Info.plist` have no counterpart here;
# `update-desktop-database` and `hicolor` have none there. One script with two
# halves that never both run is two scripts that have to be read together.
#
# A STALE INSTALL IS WORSE THAN NO INSTALL — build-macos-app.sh's rule, and it
# is worse here, because ~/.local/bin/kdx is on PATH and will be picked up by
# name for as long as it sits there. So this compiles and installs in that
# order, and there is no install-only mode to reach for by mistake.
#
# WHAT KEEPS IT CHEAP
#
# Nothing is written unless its contents actually changed, so a second run on
# an unchanged tree copies nothing and leaves every mtime alone. That is
# `install_if_changed`, lifted from build-macos-app.sh unchanged, and it is the
# whole of the rule.
#
# WHAT IS DELIBERATELY NOT HERE
#
# * No system-wide install. Everything goes under ~/.local, which needs no
#   root and is what the XDG base directory spec says user software does. A
#   distribution package is a different job with a different tool.
# * No AppImage, no Flatpak, no .deb. Each is a packaging format with its own
#   toolchain, and the thing being packaged is one static-ish binary and a PNG.
# * No checked-in artwork. The icon is drawn by kdx-gui/examples/appicon.rs,
#   the client's own rasteriser, exactly as on macOS — so both platforms show
#   the same picture and neither has a binary blob in the tree.
# * No audio configuration. See the note this prints at the end: on Linux the
#   client speaks to whatever `paplay`/`aplay`/`sox` it finds, and which of
#   those exists is the distribution's business, not this script's.

set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$here"

case "$(uname -s)" in
    Linux) ;;
    *)
        # Not a hard refusal: the XDG layout this writes is what every
        # freedesktop system reads, so a BSD desktop is served correctly too.
        # macOS is the one that is NOT — it would install a .desktop file
        # nothing reads and leave the Dock exactly as it was.
        if [ "$(uname -s)" = "Darwin" ]; then
            echo "install-linux.sh: this is macOS — use ./build-macos-app.sh instead." >&2
            exit 2
        fi
        echo "install-linux.sh: $(uname -s) is not Linux; assuming a freedesktop layout." >&2
        ;;
esac

PREFIX=${XDG_DATA_HOME:-$HOME/.local/share}
PREFIX=${PREFIX%/share}
MODE=install

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) shift; [ $# -gt 0 ] || { echo "--prefix needs a directory" >&2; exit 2; }; PREFIX=$1 ;;
        --uninstall) MODE=uninstall ;;
        --check) MODE=check ;;
        *) echo "install-linux.sh: unknown argument '$1'" >&2; exit 2 ;;
    esac
    shift
done

APP_NAME=Kadex
BIN=kdx-gui
# The installed command. `kadex` and not `kdx-gui`: the crate name is a Rust
# workspace detail, and what somebody types is the name of the program.
CMD=kadex
# Reverse-DNS for this application, and the same string build-macos-app.sh uses
# for CFBundleIdentifier — NOT the vendor's, which would collide with a real KDX
# install and would be a claim to be their software, which this is not. On Linux
# it is also the .desktop basename, so the two platforms agree on one identifier
# for one application.
APP_ID=com.github.darktka.kadex

BINDIR=$PREFIX/bin
DATADIR=$PREFIX/share
APPDIR=$DATADIR/applications
ICONDIR=$DATADIR/icons/hicolor

TARGET_DIR=${CARGO_TARGET_DIR:-$here/target}
WORK=$TARGET_DIR/appicon-linux

note() { printf '  %s\n' "$*"; }

# --- what the environment can actually do ------------------------------------
#
# Printed by every mode, because all three of these are things somebody will
# otherwise discover at the wrong moment: a silent call, an unreadable window,
# a command that is not on PATH.

report_environment() {
    echo "==> environment"

    # Audio. The client has a hand-written CoreAudio backend on macOS and
    # nothing of the kind here: kdx-gui/src/audio.rs pipes raw 11025 Hz mono
    # s16le to whichever of these it finds first, and finds nothing if none is
    # installed. Voice then reports "no playback helper is known for this
    # platform" rather than failing silently, but it still cannot make a sound.
    play=
    for p in paplay aplay sox; do
        if command -v "$p" >/dev/null 2>&1; then play=$p; break; fi
    done
    rec=
    for p in parecord arecord sox; do
        if command -v "$p" >/dev/null 2>&1; then rec=$p; break; fi
    done
    if [ -n "$play" ] && [ -n "$rec" ]; then
        note "audio: playback via $play, capture via $rec"
    else
        note "audio: MISSING — voice will have ${play:-no player} and ${rec:-no recorder}"
        note "        install one of: pulseaudio-utils / pipewire-pulse (paplay, parecord),"
        note "        alsa-utils (aplay, arecord), or sox"
    fi

    # Clipboard and URL opening, which kdx-gui/src/desktop.rs spawns rather
    # than links. Copy Line and Open URL are dead without one of these.
    clip=
    for p in wl-copy xclip xsel; do
        if command -v "$p" >/dev/null 2>&1; then clip=$p; break; fi
    done
    [ -n "$clip" ] && note "clipboard: $clip" || note "clipboard: MISSING — install wl-clipboard, xclip or xsel"
    open=
    for p in xdg-open gio; do
        if command -v "$p" >/dev/null 2>&1; then open=$p; break; fi
    done
    [ -n "$open" ] && note "open url:  $open" || note "open url:  MISSING — install xdg-utils"

    # The display server. winit dlopens both X11 and Wayland, so neither is a
    # link-time dependency and neither has to be present at build time — but
    # one of them has to be there at run time.
    if [ -n "${WAYLAND_DISPLAY:-}" ]; then
        note "display:   Wayland ($WAYLAND_DISPLAY)"
    elif [ -n "${DISPLAY:-}" ]; then
        note "display:   X11 ($DISPLAY)"
    else
        note "display:   none — \$DISPLAY and \$WAYLAND_DISPLAY are both unset."
        note "           The client needs one; the tests and kadexd do not."
    fi

    case ":${PATH}:" in
        *":$BINDIR:"*) ;;
        *) note "PATH:      $BINDIR is not on PATH — add it, or run $BINDIR/$CMD in full" ;;
    esac
}

if [ "$MODE" = check ]; then
    report_environment
    exit 0
fi

if [ "$MODE" = uninstall ]; then
    echo "==> removing"
    for f in "$BINDIR/$CMD" "$APPDIR/$APP_ID.desktop"; do
        if [ -e "$f" ]; then rm -f "$f"; note "$f"; fi
    done
    for n in 16 32 64 128 256 512; do
        f=$ICONDIR/${n}x${n}/apps/$APP_ID.png
        if [ -e "$f" ]; then rm -f "$f"; note "$f"; fi
    done
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPDIR" 2>/dev/null || true
    command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$ICONDIR" 2>/dev/null || true
    echo "removed."
    exit 0
fi

# The version, from the crate and only from the crate — build-macos-app.sh's
# rule, so the two platforms cannot report different versions of one build.
VERSION=$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' kdx-gui/Cargo.toml)
[ -n "$VERSION" ] || { echo "install-linux.sh: no version in kdx-gui/Cargo.toml" >&2; exit 1; }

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

# --- 1. the binary -----------------------------------------------------------
#
# First, and not last: everything below is installed around whatever this
# produces, so it cannot be older than it.

echo "==> cargo build --release -p $BIN"
cargo build --release -p "$BIN"

if install_if_changed "$TARGET_DIR/release/$BIN" "$BINDIR/$CMD"; then
    chmod 755 "$BINDIR/$CMD"
    note "$BINDIR/$CMD"
    CHANGED=1
fi

# --- 2. the artwork ----------------------------------------------------------
#
# The same ten PNGs build-macos-app.sh packs into an .icns, drawn by the same
# example — but installed loose, because that is what an icon theme is. The
# iconset names are macOS's; the six distinct sizes inside them are exactly
# the hicolor directories worth filling, so the mapping is a table and not a
# conversion. Nothing is rescaled: every size is drawn at that size, which is
# the whole point of appicon.rs (see its head on why a scaled 16px K is a
# smudge).

echo "==> icons"
ICONSET=$WORK/$APP_NAME.iconset
cargo run --release -q -p "$BIN" --example appicon -- --iconset "$ICONSET" >/dev/null

# iconset name -> hicolor size. 24 and 48 are not drawn and are not installed:
# hicolor lets the theme engine scale for sizes it has not got, and a 48 made
# by scaling 64 is worse than the one it would make itself.
for pair in "icon_16x16.png 16" \
            "icon_32x32.png 32" \
            "icon_32x32@2x.png 64" \
            "icon_128x128.png 128" \
            "icon_256x256.png 256" \
            "icon_512x512.png 512"; do
    src=${pair%% *}
    n=${pair##* }
    if install_if_changed "$ICONSET/$src" "$ICONDIR/${n}x${n}/apps/$APP_ID.png"; then
        note "${n}x${n}/apps/$APP_ID.png"
        CHANGED=1
    fi
done

# --- 3. the desktop entry ----------------------------------------------------
#
# Written to a temporary file and then compared, so an unchanged run does not
# touch the installed one — `install_if_changed` needs a file to compare with.
#
# `StartupWMClass` matters and is easy to miss: without it a launcher cannot
# match the running window back to the entry that started it, so the icon in
# the dock is generic even though the icon in the menu is right. winit sets the
# WM class from the binary's name.

echo "==> desktop entry"
DESKTOP=$WORK/$APP_ID.desktop
cat > "$DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=$APP_NAME
GenericName=KDX & Hotline Client
Comment=A clean-room client for the KDX and Hotline protocols. Not affiliated with Haxial.
Exec=$BINDIR/$CMD %u
Icon=$APP_ID
Terminal=false
Categories=Network;Chat;InstantMessaging;
Keywords=Kadex;KDX;Hotline;Haxial;chat;files;
StartupNotify=true
StartupWMClass=$BIN
X-KDX-Version=$VERSION
EOF

if install_if_changed "$DESKTOP" "$APPDIR/$APP_ID.desktop"; then
    note "$APPDIR/$APP_ID.desktop"
    CHANGED=1
fi

# --- 4. tell the desktop -----------------------------------------------------
#
# Both of these are caches. Both are optional — a desktop that has neither
# rescans on its own eventually — and both are skipped when nothing changed,
# because rebuilding an icon cache takes longer than everything above.

if [ "$CHANGED" = 1 ]; then
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$APPDIR" 2>/dev/null || true
        note "update-desktop-database"
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -f -t "$ICONDIR" 2>/dev/null || true
        note "gtk-update-icon-cache"
    fi
else
    note "nothing changed"
fi

echo
echo "$APP_NAME $VERSION installed under $PREFIX"
echo "  run it:  $CMD          (or $BINDIR/$CMD)"
echo "  remove:  $0 --uninstall"
echo
report_environment
