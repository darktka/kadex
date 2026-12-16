# Kadex

An open, documented specification of the **Haxial KDX** wire protocol, and
working implementations built from it.

KDX was a Hotline-style chat, news and file-transfer suite: a server, a client,
and a tracker, sold between 1999 and 2004. Haxial Software dissolved in 2009
and the final release — 1.600 — was never documented. Its protocol is
encrypted from the first byte, so no packet capture reveals even the frame
boundaries, and no public specification has ever existed.

This repository contains that specification, recovered from first principles,
plus two implementations written from it in a clean room: a Python reference
and a Rust port with a GUI client, a server, and IRC bridges.

**The deliverable is [`protocol.md`](protocol.md), not the code.** A correct,
evidence-backed spec is the thing of lasting value; the implementations exist
to prove it and to be useful.

- [protocol.md](protocol.md) — the wire protocol, §§0–9, every claim tagged
- [docs/hotline-protocol.md](docs/hotline-protocol.md) — Hotline, which the
  client also speaks (a transcription of a published protocol, not recovered)
- [docs/HANDOFF.md](docs/HANDOFF.md) — current state, and the traps worth knowing
- [impl/STATUS.md](impl/STATUS.md) — what the Python implementation covers
- [rust/README.md](rust/README.md) — what the Rust port covers, in detail

---

## What is here

| | |
|---|---|
| `protocol.md` | **The specification.** 5,600 lines. Frame format, the custom cipher and its key schedule, the handshake, and the message catalogue. |
| `impl/` | Python clean-room implementation: cipher, client, server, event layer, GUI toolkit, IRC gateway and relay, voice. |
| `rust/` | Rust port of all of the above, plus a native GUI client. No dependencies but `winit`, `softbuffer` and `ab_glyph`. |
| `analysis/` | How the protocol was recovered: key-schedule traces, decompiler output, finding notes, and the negative results. |
| `probes/` | The 90 scripts that made the measurements. `protocol.md` cites several by name as the evidence for `CONFIRMED` claims. |
| `captures/` | Labelled captured payloads — the test vectors. See [captures/README.md](captures/README.md). |
| `docker/` | The 32-bit test environment, and the harnesses that drive the original binaries. |
| `tools/` | The `LD_PRELOAD` socket shim, gdb scripts, a differential MITM proxy, and capture decoders. |
| `docs/` | Everything that is prose rather than spec or code. |

## Where it stands

The protocol is recovered through §9 and validated against live servers.
`CONFIRMED` in `protocol.md` means reproduced at least three times, or read
directly from disassembly; `LIKELY` and `GUESS` mean what they say, and every
`GUESS` names the experiment that would settle it.

**Recovered and exercised against a real server:** login at every legal name
length, chat and rooms, private messages, news, files (browse, info, upload,
download, create, delete, move, alias, rename, search), accounts and account
classes, folder-access ACLs, monitoring, the server settings blob, **DCC** and
**voice**.

**Two implementations, both standalone.** The key schedule is fully
reconstructed, so neither needs a vendor binary, an emulator or a patched
client — both log in to a stock 1.600 server as ordinary clients.

- **Python** (`impl/`): client, server, GUI, IRC gateway (`kdxirc`) and relay
  (`kdxrelay`). `impl/STATUS.md` is the inventory.
- **Rust** (`rust/`): the same, plus a native GUI client that is usable day to
  day. `rust/README.md` is unusually detailed and worth reading if you want to
  know *why* a given thing is the way it is.

**Still open**, all documented in place:

- `TrackerServ` (§7.9a) — a separate binary, not the server's protocol.
- The `{19,18}` ordering inside the folder-privilege table (§7.8), which cannot
  be settled through rename at all.
- `422 Volume Info` (§7.3) — the branch condition is known; a stock server
  cannot reach it because it shares one volume.
- Voice's §9.4 — the codec and transport are `CONFIRMED`; the audio
  capture/playback backends and the multi-peer mesh are implemented and tested
  on macOS and Linux, and the two Voice windows are the last GUI pieces.

`analysis/findings/negative-results.md` records the dead ends already paid for.
Read it before re-deriving anything.

---

## Building and running

There are two toolchains and they are independent. Nothing below needs a Haxial
binary; the vendor binaries are only required for the `--ignored` differential
tests, which compare our implementation against the originals.

### Rust

Requires Rust 1.75 or newer. Only three external crates in the whole workspace -
`winit`, `softbuffer` and `ab_glyph`, all in `kdx-ui`, the widget toolkit - and
nothing but libc below them. The GUI needs X11 or Wayland at run time; the
server and the CLI are headless.

```sh
cd rust

cargo build --workspace                     # everything
cargo test  --workspace                     # the full suite
cargo run -p kdx-gui                        # the GUI client: opens Connect
```

Specifically:

```sh
cargo run -p kdx-gui -- --connect HOST[:PORT] --login L --password P
cargo run -p kdx-gui -- --scale 2 --trace /tmp/frames.txt

cargo run -p kdx-cli -- info                # scriptable client, see --help
cargo run -p kdx-server                     # kadexd, the KDX server
```

The workspace:

| crate | what it is |
|---|---|
| `kdx-proto` | cipher, key schedule, framing |
| `kdx-net` | handshake, connections, message codecs |
| `kdx-cli` | `kdx` — a scriptable client |
| `kdx-server` | `kadexd` — the server daemon |
| `kdx-ui` | the widget toolkit (knows nothing about KDX) |
| `kdx-gui` | the client |
| `kdx-irc` | `kdxrelay` and `kdxirc`, the IRC bridges |
| `hotline-proto`, `hotline-net` | Hotline, the other protocol the client speaks |

**macOS:** build the client with `rust/build-macos-app.sh`, not `cargo build`
— it does the bundle assembly `cargo` cannot.
**Linux:** `rust/install-linux.sh` installs the client through the freedesktop
mechanisms and `rust/install-server-linux.sh` the daemon; both take `--check`,
which reports what the machine is missing.

### Python

Python 3.9 or newer. **Standard library only** — no packages to install. The
GUI needs `tkinter`, which some distributions ship separately
(`python3-tk` on Debian/Ubuntu).

```sh
cd impl
python3 tests/test_cipher.py          # each test is its own script
python3 login_test.py HOST            # log in to a server and list files
python3 kdx_gui.py                    # the Python client (needs tkinter)
```

The Python server (`impl/kdxsrv/`) is a library rather than a command: it is
instantiated with an account and a share root, as `impl/tests/test_server_features.py`
does. The command-line server is `kadexd` in the Rust workspace above.

`impl/STATUS.md` describes the modules. Each file under `impl/tests/` is a
standalone script with module-level assertions, not a `unittest` case - run
them individually, which is what `ci.sh` does.

On macOS, note that Homebrew's `python@3.13+` ships without `tkinter`, and
that LibreSSL-linked Pythons (the system one) lack `hashlib.scrypt`, which two
tests use; both cases skip rather than fail.

`impl/STATUS.md` describes the modules. Each file under `impl/tests/` is a
standalone script with module-level assertions, not a `unittest` case — run
them individually, which is what `ci.sh` does.

On macOS, note that Homebrew's `python@3.13+` ships without `tkinter`. Use the
python.org build or a `python-tk` from your package manager for the GUI and the
two tests that render.

### Everything at once

```sh
./ci.sh              # full run
./ci.sh rust         # the Rust workspace only
./ci.sh python       # impl/ only
./ci.sh vectors      # only "are the generated files still generated"
```

Each step prints its own verdict, and a step that cannot run for want of a tool
prints `SKIP` rather than failing — the difference between "this machine cannot
check it" and "this is broken". A green run is the bar; a `SKIP` is not a pass,
and the count is worth comparing between machines. `.github/workflows/ci.yml`
runs this same script.

---

## Working with the original binaries

Only needed to extend the recovery, not to use either implementation.

The vendor binaries are **not** in this repository — they are 2004 abandonware
whose copyright was never released, and redistributing them is not something
this project does. Supply your own into a gitignored `vendor/`. The Linux
builds (`KDXServer.lexe`, `KDXClient.lexe`) are the easiest to instrument: they
are 32-bit x86 ELF and need `libstdc++5:i386`.

[docker/README-images.md](docker/README-images.md) describes the container
images — rebuild them in order, since each builds on the last — and the
harnesses that drive the original client and server under them. `gdb`,
`rizin`/`radare2`, Ghidra headless and `LD_PRELOAD` are the tools.

**The client is a GUI that cannot be watched live.** Every experiment has to
end in a text artifact — a hexdump, a hook log, a pcap — or it has proved
nothing. This is not a stylistic preference; it is what has made the difference
between a measured result and a plausible one, repeatedly.

---

## Ground rules

A few rules are load-bearing and are not relaxed. They are stated in full in
[AGENTS.md](AGENTS.md); the short version:

**Public servers are read-only, and never a test target.** KDX and Hotline
servers still exist and are run by hobbyists. Connect, browse, read chat,
download a small file — behave as an ordinary guest. All experiments, sweeps,
fuzzers, sythesised frames and anything malformed go to the local server in
`docker/`, and only there. Never write anything another person can see.

**Clean room.** The only channel from `analysis/` into `impl/` and `rust/` is
`protocol.md` — prose and byte tables. Decompiler output is never copied into
implementation code. Constant tables are data rather than code and may ship.

**Evidence discipline.** Every claim in `protocol.md` carries a confidence tag,
and a tag is earned rather than asserted. A `CONFIRMED` claim additionally
requires live bytes: reading a handler tells you a shape, not that a server
uses it.

## Legal basis

Interoperability reverse engineering of abandoned software, under DMCA §1201(f)
in the United States and Article 6 of the Software Directive in the EU. No
vendor binary, no decompiler output, and no vendor code is distributed here.
Haxial's own names and marks belong to their authors; this project is not
affiliated with Haxial Software.

## Licence

MIT — see [LICENSE](LICENSE). Applies to the specification, the
implementations, and the tooling in this repository. It does not extend to the
Haxial binaries, which are not distributed here, nor to captured payloads
containing other people's text.
