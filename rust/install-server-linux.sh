#!/bin/sh
#
# Build the Kadex server on Linux and put the binary where a shell can find it.
#
#     ./install-server-linux.sh              build and install into ~/.local
#     ./install-server-linux.sh --prefix DIR ... somewhere else
#     ./install-server-linux.sh --uninstall  take it back out again
#     ./install-server-linux.sh --check      only report what the environment can do
#
# WHY THIS EXISTS, AND WHY IT IS NOT install-linux.sh
#
# `cargo build` gives you a binary at target/release/kadexd. That is the whole
# server: it needs no icon, no .desktop entry and no menu, because a daemon has
# no window and nothing launches it from a dock — a service manager or a shell
# does, by the name on PATH. So this is install-linux.sh with three of its four
# sections gone: it builds the binary, copies it to ~/.local/bin/kadexd, and
# reports the handful of things about the environment that a *server* cares
# about, which are not the ones the client cares about.
#
# The rules it does keep are that one's rules, because they are good ones:
#
# * A STALE INSTALL IS WORSE THAN NO INSTALL. ~/.local/bin/kadexd is on PATH and
#   answers to its name for as long as it sits there, so this compiles and
#   installs in that order and has no install-only mode to reach for by mistake.
# * Nothing is written unless it changed, so a second run on an unchanged tree
#   copies nothing (`install_if_changed`, lifted from install-linux.sh).
# * Everything goes under ~/.local, which needs no root — a system service unit
#   is a different job with a different tool, and this does not pretend to it.
#
# WHAT IS DELIBERATELY NOT HERE
#
# * No systemd unit, no init script. Where the binary runs as a service, how it
#   is restarted, and which user owns it are the operator's policy, not this
#   script's — and a --store passphrase belongs in that unit's secret handling
#   (see the note at the end), not in anything this writes.
# * No config file. kadexd is configured by flags and two secret files
#   (--admin-password-file, --store-passphrase-file); it reads no config of its
#   own, so there is none to install.

set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$here"

case "$(uname -s)" in
    Linux) ;;
    Darwin)
        # Unlike the client, the server has no macOS bundle to point at — it is
        # the same binary there. But this script's one Linux-specific act is
        # writing under the XDG ~/.local layout, which macOS does not read, so
        # it would install a kadexd that nothing on a Mac finds by the usual
        # means. `cargo build --release -p kdx-server` is the honest answer.
        echo "install-server-linux.sh: on macOS just build it: cargo build --release -p kdx-server" >&2
        echo "  the binary is target/release/kadexd; there is no bundle for a daemon." >&2
        exit 2
        ;;
    *)
        echo "install-server-linux.sh: $(uname -s) is not Linux; assuming a ~/.local layout." >&2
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
        *) echo "install-server-linux.sh: unknown argument '$1'" >&2; exit 2 ;;
    esac
    shift
done

BIN=kdx-server
# The installed command. `kadexd` and not `kdx-server`: the crate name is a Rust
# workspace detail, and the binary the crate produces is already named kadexd
# (its [[bin]]), which is the name its own --help and man-page voice use.
CMD=kadexd

BINDIR=$PREFIX/bin

TARGET_DIR=${CARGO_TARGET_DIR:-$here/target}

note() { printf '  %s\n' "$*"; }

# --- what the environment can actually do ------------------------------------
#
# A server cares about none of what the client's report covers — no audio, no
# clipboard, no display server, no URL opener. It cares about exactly two
# things, and both are things somebody otherwise discovers at the wrong moment:
# whether the name it was installed as is reachable, and whether the default
# port is already taken by something else (very often a stray earlier kadexd).

report_environment() {
    echo "==> environment"

    case ":${PATH}:" in
        *":$BINDIR:"*) note "PATH:   $BINDIR is on PATH — run it as '$CMD'" ;;
        *) note "PATH:   $BINDIR is not on PATH — add it, or run $BINDIR/$CMD in full" ;;
    esac

    # The default listen port (protocol.md §3: 10700/tcp). If something already
    # holds it, `kadexd` will fail to bind with "address already in use" and the
    # operator will stare at a server that will not start — most often because a
    # previous run is still up. Report it here so that is not a surprise. `ss`
    # is iproute2 and near-universal; `lsof` is the fallback; if neither is
    # present this is silent rather than wrong.
    port=10700
    held=
    if command -v ss >/dev/null 2>&1; then
        ss -ltn 2>/dev/null | awk -v p=":$port" '$4 ~ p"$" {print; found=1} END{exit !found}' >/dev/null 2>&1 && held=1
    elif command -v lsof >/dev/null 2>&1; then
        lsof -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1 && held=1
    fi
    if [ -n "$held" ]; then
        note "port:   $port/tcp is already in use — stop what holds it, or use --listen"
    else
        note "port:   $port/tcp is free (the default; narrow or change it with --listen)"
    fi
}

if [ "$MODE" = check ]; then
    report_environment
    exit 0
fi

if [ "$MODE" = uninstall ]; then
    echo "==> removing"
    if [ -e "$BINDIR/$CMD" ]; then rm -f "$BINDIR/$CMD"; note "$BINDIR/$CMD"; fi
    # The store, its passphrase file and any --admin-password-file are the
    # operator's data, live wherever they chose to put them, and are NOT this
    # script's to delete — removing the binary must never touch the accounts.
    echo "removed. Any --store file was left where it is."
    exit 0
fi

# The version, from the crate and only from the crate — install-linux.sh's rule,
# so the reported version cannot drift from what the binary answers to -V.
VERSION=$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' kdx-server/Cargo.toml)
[ -n "$VERSION" ] || { echo "install-server-linux.sh: no version in kdx-server/Cargo.toml" >&2; exit 1; }

# Copy only when the destination is missing or different. Returns 0 when it
# wrote something.
install_if_changed() {
    if [ -f "$2" ] && cmp -s "$1" "$2"; then
        return 1
    fi
    mkdir -p "$(dirname -- "$2")"
    cp -- "$1" "$2"
    return 0
}

# --- the binary --------------------------------------------------------------
#
# Build first, then install, so what lands on PATH is never older than the
# source — the same order and the same reason as the client's script.

echo "==> cargo build --release -p $BIN"
cargo build --release -p "$BIN"

if install_if_changed "$TARGET_DIR/release/$CMD" "$BINDIR/$CMD"; then
    chmod 755 "$BINDIR/$CMD"
    note "$BINDIR/$CMD"
else
    note "nothing changed"
fi

echo
echo "kadexd $VERSION installed under $PREFIX"
echo "  run it:  $CMD --help          (or $BINDIR/$CMD --help)"
echo "  a quick start, in-memory, with an owner and a share:"
echo "      $CMD --name 'My Server' --root ~/kadex-files \\"
echo "           --admin admin --admin-password-file ~/.kadex-admin-pw"
echo "  to keep accounts across restarts, add --store and a passphrase:"
echo "      KDX_STORE_PASSPHRASE=... $CMD --store ~/kadex.store ..."
echo "      (never pass a passphrase as an argument — 'ps' shows it to every user)"
echo "  remove:  $0 --uninstall"
echo
report_environment
