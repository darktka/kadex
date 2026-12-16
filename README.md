# Kadex

An open, documented specification of the **Haxial KDX** wire protocol, and a
Rust implementation built from it.

KDX was a Hotline-style chat, news and file-transfer suite: a server, a
client, and a tracker, sold between 1999 and 2004. Haxial Software dissolved in
2009 and the final release — 1.600 — was never documented. Its protocol is
encrypted from the first byte, so no packet capture reveals even the frame
boundaries, and no public specification has ever existed.

This repository contains that specification, recovered from first principles,
and a clean-room implementation in Rust: a GUI client, a server daemon, a
scriptable CLI, and two IRC bridges.

**The deliverable is [`protocol.md`](protocol.md), not the code.** A correct,
evidence-backed spec is the thing of lasting value; the implementation exists
to prove it and to be useful.

- [protocol.md](protocol.md) — the KDX wire protocol, §§0–9, every claim tagged
- [docs/hotline-protocol.md](docs/hotline-protocol.md) — Hotline, which the
  client also speaks (a transcription of a published protocol, not recovered)
- [rust/README.md](rust/README.md) — what the Rust workspace covers, in detail
- [AGENTS.md](AGENTS.md) — the working rules the project runs under

> **Scope of this repository.** The recovery work that produced the evidence —
> the capture corpus, the probe scripts, the analysis tree, and the Python
> reference implementation — is kept in the project's private working tree and
> is not published here. Where `protocol.md` or a doc cites `impl/...`,
> `captures/...` or a probe by name, it names a file in that tree, not here.

---

## What is here

| | |
|---|---|
| `protocol.md` | **The specification.** ~5,600 lines. Frame format, the custom cipher and its key schedule, the handshake, and the message catalogue. |
| `rust/` | The implementation: `kdx-proto` (cipher), `kdx-net` (framing and codecs), `kdx-gui` (the client), `kdx-server` (`kadexd`, the daemon), `kdx-cli`, `kdx-irc` (the bridges), `hotline-proto`/`hotline-net`, and `kdx-ui` (the widget toolkit). |
| `docs/` | Prose: the Hotline protocol, the IRC gateway and relay manuals, themes, ideas. |
| `docker/kdxd/` | The daemon as a locked-down container. |
| `ci.sh` | Everything checkable without a vendor binary, one script. |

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

**The implementation is standalone.** The key schedule is fully reconstructed,
so nothing here needs a vendor binary, an emulator or a patched client — the
client logs in to a stock 1.600 server as an ordinary client, and `kadexd` is
a server the vendor's own client logs into.

**Still open**, documented in place in `protocol.md`:

- `TrackerServ` (§7.9a) — a separate binary, not the server's protocol.
- The `{19,18}` ordering inside the folder-privilege table (§7.8), which
  cannot be settled through rename at all.
- `422 Volume Info` (§7.3) — the branch condition is known; a stock server
  cannot reach it because it shares one volume.
- Voice's §9.4 — the codec and transport are `CONFIRMED`; the audio
  capture/playback backends and the multi-peer mesh are implemented and
  tested on macOS and Linux, and the two Voice windows are the last GUI
  pieces.

---

## Building and running

Nothing here needs a Haxial binary. Rust 1.75 or newer; only three external
crates in the whole workspace — `winit`, `softbuffer` and `ab_glyph`, all in
`kdx-ui`, the widget toolkit — and nothing but libc below them. The GUI needs
X11 or Wayland at run time; the server and the CLI are headless.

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

### Checks

```sh
./ci.sh              # full run
./ci.sh rust         # the Rust workspace only
```

Each step prints its own verdict, and a step that cannot run for want of a
tool prints `SKIP` rather than failing — the difference between "this machine
cannot check it" and "this is broken". A green run is the bar; a `SKIP` is not
a pass. `.github/workflows/ci.yml` runs this same script.

The `--ignored` tests are live differential tests against a real
`KDXServer.lexe`; the vendor binary is deliberately not in this repository,
which is why `ci.sh` leaves them out.

### The daemon as a container

```sh
cd docker/kdxd
mkdir -p secrets && chmod 700 secrets
openssl rand -base64 32 > secrets/store-passphrase
printf '%s\n' 'a-good-password' > secrets/admin-password
docker compose up -d --build
```

`docker/kdxd/README.md` has the details and the warnings.

---

## Ground rules

A few rules are load-bearing and are not relaxed. They are stated in full in
[AGENTS.md](AGENTS.md); the short version:

**Public servers are read-only, and never a test target.** KDX and Hotline
servers still exist and are run by hobbyists. Connect, browse, read chat,
download a small file — behave as an ordinary guest. All experiments, sweeps,
fuzzers, synthesised frames and anything malformed go to a server you run
yourself, and only there. Never write anything another person can see.

**Clean room.** The only channel from analysis into `rust/` is `protocol.md`
— prose and byte tables. Decompiler output is never copied into
implementation code. Constant tables are data rather than code and may ship.

**Evidence discipline.** Every claim in `protocol.md` carries a confidence
tag, and a tag is earned rather than asserted. A `CONFIRMED` claim
additionally requires live bytes: reading a handler tells you a shape, not
that a server uses it.

## Legal basis

Interoperability reverse engineering of abandoned software, under DMCA
§1201(f) in the United States and Article 6 of the Software Directive in the
EU. No vendor binary, no decompiler output, and no vendor code is distributed
here. Haxial's own names and marks belong to their authors; this project is
not affiliated with Haxial Software.

## Licence

MIT — see [LICENSE](LICENSE). Applies to the specification, the
implementation, and the tooling in this repository. It does not extend to the
Haxial binaries, which are not distributed here.
