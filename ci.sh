#!/bin/sh
# Everything that can be checked without a vendor binary, a display or a
# network, in one place.
#
# `docs/MOVING-TO-LINUX.md` §6 asked for this: "there is still no Windows audio
# backend in Rust, and no CI that compiles the Linux or Windows paths. The
# Linux half of that is now checked by hand (§3); a container that runs
# `cargo test` would make it permanent." This is that, as a script rather than
# a container, because the script is the part that has to exist either way -
# `.github/workflows/ci.yml` is four lines that call it, and so is any
# container.
#
#   ./ci.sh              everything
#   ./ci.sh rust         the Rust workspace only
#   ./ci.sh python       impl/ only
#   ./ci.sh vectors      only the "are the generated files still generated"
#
# Exit status is 0 when every step passed. Each step prints its own verdict,
# and a step that cannot run for want of a tool prints SKIP and does not fail
# the run - the difference between "this machine cannot check it" and "this is
# broken" is the whole point of the exercise.
#
# What is deliberately NOT here:
#
#   * `cargo fmt --check`. The tree is not rustfmt-clean and never has been;
#     making it so is a whole-tree reformat that would bury every future diff,
#     and it is a decision for a person rather than for this script.
#   * The `--ignored` live tests. They need `KDXServer.lexe` listening, which
#     is a vendor binary this repository does not carry. `rust/kdx-net/tests/
#     live.rs` says how to start one; run it by hand after a change to the
#     handshake.
#   * The GUI tests that want a display. They skip themselves.

set -eu
cd "$(dirname "$0")"

WHAT="${1:-all}"
FAILED=0
STEPS=0

say()  { printf '\n== %s\n' "$1"; }
ok()   { printf '   ok   %s\n' "$1"; STEPS=$((STEPS + 1)); }
skip() { printf '   SKIP %s\n' "$1"; }
bad()  { printf '   FAIL %s\n' "$1"; FAILED=$((FAILED + 1)); STEPS=$((STEPS + 1)); }

run() { # run DESCRIPTION COMMAND...
    _what="$1"
    shift
    if "$@" >/tmp/kdx-ci-step.log 2>&1; then
        ok "$_what"
    else
        bad "$_what"
        sed 's/^/        /' /tmp/kdx-ci-step.log | tail -40
    fi
}

# ---------------------------------------------------------------------------
# the Rust workspace
# ---------------------------------------------------------------------------
if [ "$WHAT" = all ] || [ "$WHAT" = rust ]; then
    say "rust"
    if ! command -v cargo >/dev/null 2>&1; then
        skip "no cargo on this machine"
    else
        run "cargo build --workspace" cargo build --manifest-path rust/Cargo.toml --workspace
        run "cargo test --workspace" cargo test --manifest-path rust/Cargo.toml --workspace
        # `-D warnings` is the point: a warning nobody fails on is a warning
        # that accumulates until nobody reads the output at all.
        run "cargo clippy --all-targets -D warnings" \
            cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings

        # The no-dependency rule, checked rather than asserted. `kadexd` is the
        # one that matters: audio, the clipboard and the window toolkit all
        # live in kdx-gui precisely so that this line stays short.
        if cargo build --manifest-path rust/Cargo.toml --release -p kdx-server \
                >/tmp/kdx-ci-step.log 2>&1; then
            KDXD=rust/target/release/kadexd
            if [ ! -f "$KDXD" ]; then
                bad "cargo built kdx-server but $KDXD is not there"
            elif command -v ldd >/dev/null 2>&1; then
                # Anything outside libc, libgcc_s, the loader and the vdso is a
                # third-party dependency that has crept into the daemon.
                EXTRA=$(ldd "$KDXD" | awk '{print $1}' \
                    | grep -Ev '^(linux-vdso|libc|libm|libgcc_s|libdl|libpthread)\.so|^/lib64/ld-|^/lib/ld-' \
                    || true)
                if [ -z "$EXTRA" ]; then
                    ok "kadexd links nothing third-party"
                else
                    bad "kadexd links something third-party: $EXTRA"
                fi
            elif command -v otool >/dev/null 2>&1; then
                # otool exits 0 with the message on stdout when it cannot read
                # the file, so the dependency line has to be produced before it
                # is believed: an empty list from a failed run reads exactly
                # like a clean one, and this step said "ok" for a while while
                # the binary it was inspecting did not exist.
                if ! DEPS=$(otool -L "$KDXD" 2>&1); then
                    bad "otool could not read $KDXD: $DEPS"
                else
                    EXTRA=$(printf '%s\n' "$DEPS" | tail -n +2 | grep -v libSystem || true)
                    if [ -z "$EXTRA" ]; then
                        ok "kadexd links nothing but libSystem"
                    else
                        bad "kadexd links something third-party: $EXTRA"
                    fi
                fi
            else
                skip "no ldd or otool: cannot check kadexd's dependencies"
            fi
        else
            bad "cargo build --release -p kdx-server"
            tail -20 /tmp/kdx-ci-step.log | sed 's/^/        /'
        fi

        # The other platforms' arms, which this host does not otherwise
        # compile. `kdx-gui` is the only crate with real per-platform code -
        # CoreAudio on macOS, the pipe backends elsewhere, and no Windows
        # audio at all yet - so it is the one that rots silently.
        for TARGET in x86_64-pc-windows-gnu aarch64-apple-darwin; do
            if rustc --print target-libdir --target "$TARGET" >/dev/null 2>&1 \
                && [ -d "$(rustc --print target-libdir --target "$TARGET" 2>/dev/null)" ]; then
                run "cargo check --target $TARGET" \
                    cargo check --manifest-path rust/Cargo.toml --workspace \
                                --all-targets --target "$TARGET"
            else
                skip "no std for $TARGET (rustup target add $TARGET)"
            fi
        done
    fi
fi

# ---------------------------------------------------------------------------
# the generated files are still what the generator generates
# ---------------------------------------------------------------------------
#
# Every `gen_*.py` reads `impl/` and writes a vector file the Rust tests
# assert against. If the two drift, the Rust goes on agreeing with a snapshot
# of a Python that has since changed - which is exactly the failure the
# vectors exist to prevent, wearing the vectors' own clothes.
if [ "$WHAT" = all ] || [ "$WHAT" = vectors ]; then
    say "generated vectors"
    if ! command -v git >/dev/null 2>&1; then
        skip "no git: cannot tell whether the generated files moved"
    elif ! command -v python3 >/dev/null 2>&1; then
        skip "no python3"
    else
        GENERATED="rust/kdx-proto/tests/vectors.txt rust/kdx-net/tests/vectors.txt
                   rust/kdx-server/vectors/store.txt"
        DIRTY=$(git status --porcelain -- $GENERATED 2>/dev/null || true)
        if [ -n "$DIRTY" ]; then
            skip "the vector files have uncommitted edits; not regenerating over them"
        else
            REGEN_OK=1
            for GEN in rust/gen_vectors.py rust/gen_net_vectors.py rust/gen_store_vectors.py; do
                if ! python3 "$GEN" >/tmp/kdx-ci-step.log 2>&1; then
                    bad "$GEN"
                    tail -20 /tmp/kdx-ci-step.log | sed 's/^/        /'
                    REGEN_OK=0
                fi
            done
            if [ "$REGEN_OK" = 1 ]; then
                if git diff --quiet -- $GENERATED; then
                    ok "the committed vectors are what impl/ produces today"
                else
                    bad "the committed vectors differ from what impl/ produces"
                    git diff --stat -- $GENERATED | sed 's/^/        /'
                fi
            fi
        fi
    fi
fi

# ---------------------------------------------------------------------------
# impl/
# ---------------------------------------------------------------------------
#
# One process per file, because that is how they are written: each is a script
# with assertions at module level rather than a unittest case, and several
# open sockets and threads that a shared interpreter would leak between them.
if [ "$WHAT" = all ] || [ "$WHAT" = python ]; then
    say "python (impl/)"
    if ! command -v python3 >/dev/null 2>&1; then
        skip "no python3"
    else
        PASSED=0
        SKIPPED=0
        for T in impl/tests/test_*.py; do
            if OUT=$( (cd impl && timeout 300 python3 "tests/$(basename "$T")") 2>&1 ); then
                if printf '%s' "$OUT" | grep -qi 'skip'; then
                    SKIPPED=$((SKIPPED + 1))
                else
                    PASSED=$((PASSED + 1))
                fi
            else
                bad "$T"
                printf '%s\n' "$OUT" | tail -20 | sed 's/^/        /'
            fi
        done
        ok "$PASSED test file(s) passed, $SKIPPED skipped for want of a fixture"
        # A skip is not a failure, but a *new* skip usually means a fixture did
        # not make it onto this machine - `docs/MOVING-TO-LINUX.md` §2 says to
        # compare the count after a move.
        printf '        (a skip means a missing capture, display or tool; compare the\n'
        printf '         count against another machine before trusting a green run)\n'
    fi
fi

say "summary"
if [ "$FAILED" = 0 ]; then
    printf '   %d step(s), all green\n' "$STEPS"
    exit 0
fi
printf '   %d of %d step(s) FAILED\n' "$FAILED" "$STEPS"
exit 1
