# The Rust port

A port of `impl/` to Rust, for the reason the project exists in the first
place: KDX was a thing you downloaded and ran, and a single binary with no
runtime is that. Decided in `IDEAS.md` §8; started 2026-08-21.

## Where it is

```
rust/
  kdx-proto/   cipher, key schedule, framing        <- done
  kdx-net/     handshake, connections, messages     <- done (client path)
  kdx-cli/     a scriptable client                  <- done
  kdx-server/  the daemon                           <- done
  kdx-ui/      the widget toolkit, a port of kdxui  <- done
  kdx-gui/     the client itself, a port of kdx_gui.py  <- connect, chat, users
```

`kdx-ui` is the toolkit and knows nothing about KDX: a `ListView` does not know
it is showing users, a `Window` does not know it belongs to a server. The client
- login, sidebar, chat, news, files, transfers, accounts, settings - is
`impl/kdx_gui.py` and **is** `kdx-gui`. The two names are deliberately different
so neither can quietly absorb the other, and the dependency runs one way only.

`kdx-gui` is a vertical slice, not the whole client: **connect, the session on a
worker thread, a window per server with the user list and the public chat live
in both directions, the sidebar and its menus, markdown for chat lines, the
address book, the settings file and the conversation logs.** Private messages,
files, transfers, news, accounts, the tracker, voice and appearances are not
built; every one of them has a named seam in `kdx-gui/src/lib.rs`'s module map
and in the menus, where they appear greyed out with the reason.

More than one server at a time, which the Python defers, because per-server
state and per-server windows make it nearly free - and because it deletes a
whole class of bug. `kdx_gui.py` keys its windows by *role* and shares them
between connections, so an inbound message for a server that is not on screen
goes through a `_NoWindows()` and is silently dropped; here, state is updated
for every event from every server whether or not a window exists, and widgets
are written only from state. `kdx-gui/src/state.rs` says so at the top and
`tests/headless_client.rs` has the test that proves it.

    cargo run -p kdx-gui                         # opens the connect window
    cargo run -p kdx-gui -- --connect HOST[:PORT] --login L --password P
    cargo run -p kdx-gui -- --scale 2 --trace /tmp/frames.txt

It keeps `~/.kdx`: `settings.conf` (`key = value` lines, not JSON),
`addressbook.tsv` (**passwords in the clear, and `book.rs` says why**), and
`history/<host>_<port>/<room>.log` in `impl/kdxlog.py`'s exact format, so the
two clients can read each other's transcripts. The history is filed under the
ADDRESS and never under the name a server announces: a server can rename itself
at any time and keying on that would lose everything said before the rename.

`kdx-net` logs in to the vendor's own 2004 server: `cargo test -p kdx-net
--test live -- --ignored` does it against a real `KDXServer.lexe`, and the
file says how to start one. What is proven is the **client** path, and `kdx-cli` proves most of it against
the vendor's own server: users, server info, chat both ways, the news board
including a post that survives a round trip, file listings, and **downloads
that are byte-exact by md5** - including a name with spaces, accents and `№`.
So the transfer path (§7.4) is no longer just loopback-tested.

Still unproven: the **voice** link (§9.2) and the **tracker** link (§7.9a) -
`kdx tracker` fails cleanly against a server because a server is not a tracker,
and no tracker has been available to point it at. The DCC *peer* direction is
also unproven, and it is the one place the story-position correction changes
observable behaviour, since a spec-following peer may demand a position our
Python would never have picked.

One weakness worth stating because a green test run hides it: the client
checks the accept **one byte deep**. A peer holding no key at all completes
our handshake and fails only on the first real frame.

## No dependencies, on purpose - and the one crate that cannot keep it

`kdx-proto`, `kdx-net`, `kdx-cli` and `kdx-server` have **none**, including for
SHA-1, which is forty lines of a published standard carried in `src/sha1.rs`.
A KDX binary that needs a package manager to build is not the thing being aimed
at. `otool -L target/debug/kdxd` prints `libSystem` and nothing else.

`kdx-ui` cannot keep it, because a window and a font rasteriser are not in std.
It takes exactly three crates, all with `default-features = false`, each argued
by name in `kdx-ui/Cargo.toml`: **winit** (a window and its input), **softbuffer**
(a CPU-drawn `u32` buffer to the screen, in the `0x00RRGGBB` word format that is
already our `Color`), and **ab_glyph** (a TrueType outline to a coverage bitmap,
chosen over fontdue because it separates measurement from rasterisation). No GUI
framework, no canvas library, no async runtime, no image decoder.

The trimmed feature sets are not cosmetic. winit's default `wayland-csd-adwaita`
drags in `sctk-adwaita`, which drags in `tiny-skia` - a complete 2D rasteriser,
arriving by the back door to draw a Wayland title bar we draw ourselves. Turning
it off, with `kms` off in softbuffer, removes thirteen crates from the Linux
tree: `sctk-adwaita tiny-skia tiny-skia-path arrayref arrayvec strict-num drm
drm-ffi drm-fourcc drm-sys linux-raw-sys bytemuck_derive syn`. Measured today,
transitive crates per build target, this crate excluded:

    cargo tree -p kdx-ui -e normal --target T --prefix none \
      | sed 's/ (\*)$//' | sort -u | wc -l

| | macOS | Linux | Windows |
|---|---|---|---|
| default features | 39 | 79 | 20 |
| as specified | 39 | **66** | 20 |

The saving is entirely Linux; on macOS and Windows the flags change nothing, and
the feature trim is worth keeping anyway. **The `sed` matters** - without it the
`(*)` already-printed markers are counted as separate crates and every figure
comes out about a third too high.

A shared workspace `Cargo.lock` does not put a dependency into a binary, so the
other four crates are unchanged and it is shown rather than claimed:
`cargo tree -p kdx-proto -e normal` is one line, and `kdx-server` resolves to
`kdx-net -> kdx-proto` and nothing else. `kdx-ui`'s own binary links Apple's
frameworks on macOS and libc plus dlopened X11/Wayland on Linux - nothing
third-party either way. That is a real change of character and it is the price
of a window.

The three DejaVu 2.37 faces in `kdx-ui/fonts/` are `include_bytes!`d into the
binary (1.8 MB). They are freely-licensed third-party assets, not vendor
binaries, so they live in git; `fonts/LICENSE-DejaVu.txt` is the upstream notice
verbatim, which is what the Bitstream Vera licence asks for.

**Every text-bearing golden image is pinned to the `ab_glyph` version and the
font bytes together**, so a bump to either invalidates all of them at once. The
non-text goldens (`raster-geometry`, `widgets_menu_icons`) are kept separate
precisely so a font bump cannot mask a geometry regression.

## How it is checked

Three layers, weakest to strongest:

1. **Round trips.** Encrypt then decrypt, encode then decode. Catches nothing
   but self-consistency, which is why it is not the point.
2. **Vectors from the Python** (`tests/vectors.txt`). `impl/kdx/` is checked
   against the vendor binaries in *both* directions - our client drives their
   server, their client drives our server - so agreeing with it is not
   agreeing with ourselves. Regenerate with `python3 rust/gen_vectors.py`.
3. **A real captured session** (`tests/capture.txt`), and for `kdx-net` a
   **live login** to the vendor's server. A session context and
   the frames that went with it, produced by the vendor's own binaries. The
   Rust decodes the 576-byte user-list frame and finds inside it the exact
   payload the vendor client logged building.

`tests/capture.txt` is **gitignored**, like `captures/` itself: those are the
vendor's bytes and this repository does not redistribute them. The test says
`SKIP` when it is missing rather than passing quietly.

    cargo test              # all of the above
    cargo clippy --all-targets

For `kdx-ui` there is a fourth layer, because a toolkit's output is a picture:
**golden images**. `Buffer::hash` is FNV-1a over the pixels and `Buffer::write_png`
is a hand-rolled PNG with stored deflate blocks, so neither needs a dependency.
`assert_golden` never rewrites the expected value - on a mismatch it writes
`target/golden/<name>.png` and fails with that path, and `KDXUI_GOLDEN=write`
prints fresh hashes for you to paste in deliberately, having looked at the
pictures. Everything except "does a window appear" is testable with no screen:
`NullSurface` measures and draws nothing, and `Ui::render_once` draws a whole
desktop into a buffer with no window and no event loop.

    cargo run -p kdx-ui --example integration_shot   # the whole toolkit, headless

## Porting rules

* **`protocol.md` stays the specification.** The Python was written from it;
  the Rust is a port of that Python, which is not the clean-room boundary -
  the boundary is between vendor *analysis* and any implementation, and both
  implementations sit on the far side of it.
* **Constant tables ship as data.** `kdx-proto/tables/*.bin` are the vendor's
  constants the way a CRC polynomial is a constant. The two JSON tables in
  `impl/kdx/tables/` become `.bin` here so the crate needs no JSON parser.
* **Anything the port gets wrong must fail loudly.** `decode` returns `None`
  rather than a half-read frame, and a header length that overruns its frame
  is refused - that field arrives from the network.
