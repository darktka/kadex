# Moving this tree to a Linux machine

Written on the Mac it is being moved off, checked against the tree as it stands.
Everything here has been verified on this machine except the two things that
need the Linux box itself, and those are marked.

## 1. What to copy, and what not to

The working directory is **9.3 GB**, and **8.3 GB of that is `rust/target`** —
Mach-O objects for `aarch64-apple-darwin`, worth nothing on Linux and rebuilt in
a couple of minutes. Copy everything else.

| path | size | in git? | copy |
|---|---|---|---|
| `rust/` minus `target/` | 8.4 MB | yes | **yes** |
| `rust/target/` | 8.3 GB | no | **no** — Darwin objects |
| `.git/` | 23 MB | — | **yes** |
| `impl/`, `docker/`, `tools/`, `analysis/`, `*.md` | ~8 MB | yes | **yes** |
| `vendor/` | 665 MB | **no** | **yes** — see §4, it is worth *more* on Linux |
| `captures/` | 343 MB | **no** (a handful forced in) | **yes** — this is the evidence |
| `run/` | 111 MB | `probes/` only, as of now | **yes** |
| `rust/kdx-proto/tests/capture.txt` | 11 KB | **no** | **yes**, or regenerate |

**Four of those are gitignored and irreplaceable.** `vendor/` is the Haxial
binaries, `captures/` is every byte ever recorded off them, `run/` holds the
share directories and the client profile the docker harness uses, and
`capture.txt` is extracted from `captures/`. A `git clone` gets you none of
them. If you move by cloning rather than copying, you have moved the code and
left the evidence behind, and most of `protocol.md` becomes unreproducible.

### The copy itself

```sh
rsync -a --info=progress2 \
      --exclude 'rust/target/' \
      --exclude '.DS_Store' \
      ~/Documents/GitHub/reverse_KDX.nosync/  user@linuxbox:~/reverse_KDX/
```

`rsync -a` without `-X` is deliberate: it drops macOS extended attributes,
which is what you want. Every tracked file on this Mac carries a
`com.apple.provenance` xattr that cannot be removed (macOS refuses), and it is
meaningless on Linux.

**If you use `tar` instead, disable AppleDouble first:**

```sh
COPYFILE_DISABLE=1 tar --exclude='rust/target' -czf kdx.tgz reverse_KDX.nosync
```

Without `COPYFILE_DISABLE=1`, macOS `tar` writes a `._filename` companion for
every file with an xattr — which is every file here — and a Linux extraction
gets several thousand junk files scattered through the tree.

`.DS_Store` files have been deleted and are gitignored, so there are none to
carry.

## 2. Toolchain on the far side

```sh
# Rust. 1.75 or newer — `rust-version` in rust/Cargo.toml is the floor, and
# it is deliberately old: every distro's packaged rustc clears it.
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Build dependencies: none beyond a linker. kdx-proto, kdx-net, kdx-cli and
# kdx-server have no crates at all; kdx-ui takes exactly three (winit,
# softbuffer, ab_glyph) and both display backends are dlopened, not linked, so
# nothing X11 or Wayland is needed to BUILD.

# Python for impl/ and the probe scripts: 3.9 or newer, stdlib only. Checked,
# not assumed — every .py in the tree parses under 3.9 feature rules, and
# nothing uses match statements or PEP 604 annotations.
python3 --version
```

Then, to prove the move:

```sh
cd rust && cargo test --workspace     # 53 test binaries, all green here
cd ../impl && for t in tests/test_*.py; do python3 "$t" || echo "FAIL $t"; done
```

Both suites are green on this Mac as of the last commit. **Sixteen test files
can print `SKIP` and pass** when a capture, `capture.txt`, or a built `kdxd` is
absent — so a green run does not by itself prove the evidence came across. Skim
the output for `SKIP` on the first run and compare it against a run here; a new
one means something in `captures/` did not make the trip. `./ci.sh python`
counts them for you.

**Done, and the count was one.** Everything came across: 43 of the 44 Python
files pass and one skips, for a tool rather than a fixture (`test_chrome_pixels`
wants ImageMagick's `import`, which cannot grab a root window under Wayland).
The move also *found* something, which is the better argument for making it:
`tests/test_window_fit.py` skips without a `DISPLAY` and a Mac has none, so it
had never run — and on its first Linux run it caught the news window's
`Reply...` button hanging 24 px off the frame after any resize.

## 3. Running the client on Linux

```sh
cd rust
./install-linux.sh          # build, install to ~/.local, and report the environment
./install-linux.sh --check  # just the report
```

That script is the counterpart of `build-macos-app.sh`: it builds the release
binary, draws the icon at six sizes with the client's own rasteriser, installs
a `.desktop` entry, and tells you what the machine is missing. Its header says
why it is a separate script rather than a branch.

**The client spawns helpers on Linux where it links frameworks on macOS**, so
these are runtime dependencies, not build ones. `--check` names whichever are
absent:

| for | install one of |
|---|---|
| voice playback | `pulseaudio-utils` / `pipewire-pulse` (`paplay`), `alsa-utils` (`aplay`), `sox` |
| voice capture | the same packages (`parecord`, `arecord`, `sox`) |
| clipboard | `wl-clipboard`, `xclip`, `xsel` |
| opening URLs | `xdg-utils` (`xdg-open`) |

### What is different about voice on Linux

macOS has a hand-written CoreAudio backend (`audio_mac.rs`, verified on
hardware). Linux has none, by design: `audio.rs` pipes raw 11025 Hz mono
`s16le` to `paplay`/`aplay`/`sox`. The command lines came from
`impl/kdx/audio.py`, which has run on Linux; the Rust plumbing around them is
tested through an `sh` stand-in.

**This was run on real Linux hardware on 2026-08-27, and it found two things.**
The section below is what it said before that, kept because it is what the move
was for; what follows it is what happened.

> The device picker in Voice Controls will be **greyed out**: `input_devices()`
> and `output_devices()` return empty off macOS, and the buttons disable
> themselves rather than pretending. Pick the device in PulseAudio/PipeWire
> instead. Everything else — the gate, push-to-talk, mute, sensitivity, the
> mesh, UPnP — is platform-neutral.

#### What the hardware run found

**`parecord` buffers about two seconds before it hands over anything.** The
first run reported *NOTHING ARRIVED — the microphone is not delivering*, which
was wrong: the audio was coming, two seconds late. Measured against three
different inputs, because the first guess was the Bluetooth headset:

| input | no flag | `--latency-msec=100` |
|---|---|---|
| USB webcam microphone | first bytes at 2.16 s | 0.13 s |
| Bluetooth headset | 2.01 s | 0.14 s |
| built-in analog line | 2.22 s | 0.14 s |

Same lag on all three, so it is `parecord`'s default buffer and not any device.
The **rate** was right either way — it is *when* the audio arrives that was
wrong, which is why a test that counts samples over a long run cannot see it,
and why this needed hardware. `arecord` needs no equivalent (0.10 s with no
flags), and `paplay` measured 64 ms to first sound with no flag against 59 ms
with one, so only the recorder changed. Both `audio.rs` and `impl/kdx/audio.py`
carry the flag and the table now.

**The device picker is no longer greyed out.** `input_devices()` and
`output_devices()` read `pactl list sinks|sources` under `LC_ALL=C`, and
`open_sink`/`open_source` pass the choice through as `paplay -d` / `aplay -D`.
Monitor sources are left out: picking one in a voice client sends the far end
its own voice back. Verified by asking PulseAudio which source each spawned
child was actually attached to, for two microphones and one speaker.

A helper that cannot be told which device to use — `sox` — is **skipped** when
a device has been named rather than run anyway, because silently recording from
a different microphone than the one somebody picked is worse than saying
nothing could honour it. Note that `paplay` and `parecord` themselves fall back
to the system default for a device that no longer exists; the Voice Controls
window is what notices, and already says *"not connected"* against a chosen
device it cannot find.

With both fixed, on the Bluetooth headset: first sample after 120 ms, 11025 Hz,
real signal, and microphone → ADPCM → speaker correlating **0.997** with what
went in — against the 0.998 the Python measured on macOS.

### Verified before the move

The non-macOS code paths were compiled and tested on this machine by
temporarily inverting the `target_os` gate: `cargo check -p kdx-gui
--all-targets` is clean and **all 30 client test binaries pass with the Linux
arms live**. So the Linux build will not fail to compile. Whether `paplay`
actually makes a sound is the part only the Linux box can answer.

**It did, and the suite was green the whole time it was wrong.** That is the
thing to take from this: a passing test run said nothing about whether voice
worked, because the one defect was in *when* a helper delivers audio and every
test that could have caught it was measuring how much.

## 4. The thing that gets *better* on Linux

`vendor/` holds the Haxial binaries for three platforms, and the Linux ones are
native:

```
vendor/KDXServer.lexe        ELF 32-bit LSB, Intel 80386
vendor/KDXClient.lexe        ELF 32-bit LSB, Intel 80386
vendor/KDXTrackerServ.lexe   ELF 32-bit LSB, Intel 80386
```

On this Mac they can only run inside a container. On an **x86-64** Linux host
they run directly, which makes capture sessions far cheaper — and capture
sessions are what most of the remaining work is blocked on (§6).

They need 32-bit libraries, including one that predates every current distro:

```
libc.so.6  libm.so.6  libgcc_s.so.1  libX11.so.6   (32-bit)
libstdc++.so.5                                     (gcc 3.3 — not packaged any more)
```

`docker/Dockerfile` already solves this and is the fallback: it is an
`i386/debian:bullseye` image that unpacks `libstdc++5_3.3.6-18_i386.deb` from
`archive.debian.org` into `/opt/legacy`. On Linux that container also gets
faster and simpler — no emulation layer — and `--add-host=host.docker.internal:host-gateway`,
which the harness scripts already use, resolves to the bridge address natively.

**On an arm64 Linux host none of this applies**: the vendor binaries are i386
and will need `qemu-user-static` or `box86`. Worth knowing before you pick the
machine.

## 5. What changed in the tree to make this move safe

* **`.DS_Store` removed** everywhere and already gitignored.
* **`probes/` is now committed** — 85 probe scripts, 356 KB. The ignore rule
  was `run/`, which swallowed them; `protocol.md` cites three of them by name
  (`loginsweep.py`, `bitprobe.py`, `serve.py`) as the evidence for `CONFIRMED`
  entries, as does `impl/tests/test_privileges.py`. A clone could not open them.
  The rule is now `run/*` with `!probes/`, so the share directories and the
  client profile stay out and the project's own code comes in.
* **`probes/liveхs.py` renamed to `livexs.py`.** The original had a Cyrillic
  `х` (U+0445) where it looked like an ASCII `x` — a filename that cannot be
  typed and would not match a `grep` for what it appears to say.
* **64 scripts got their executable bit.** Every `.sh` and `.py` in the tree
  with a `#!` line is now `+x`; several were `644`, which on Linux means
  `./script` fails with *Permission denied* where on macOS people had been
  running them through `sh` by habit.
* **`rust/install-linux.sh` added** — see §3.

## 6. What is left to build (surveyed, verified)

53 open items, of which these are the ones the move actually changes:

**Unblocked by moving to Linux** — all of these want a capture session with the
vendor binaries, which becomes cheap on an x86-64 Linux host:

1. **222/223 Get Chat DCC Addresses.** The last deferred command in the client
   (`Voice Conference With This Room`). Needs two vendor clients in a
   voice-flagged room; `docker/wine-two.sh` already stands them up.
2. **The tracker registration key** (§7.9a UDP). Gates a clean-room tracker and
   kdxd ever appearing in a listing. `tools/frida/cipherpair.gdb` captures the
   triple; `vendor/KDXTrackerServ.lexe` now runs natively.
3. **The `%KDXSSTG` settings blob** — ten of twelve strings undecoded. Blocks
   saving settings on any real server that has a greeting or an address list.
4. **Frame fragmentation** (§3's outer loop). Needs a listing large enough to
   drive it; every reader in the tree assumes one message per frame.

**Not blocked on anything** — the largest are `kdxd`'s upload half
(415/416/417/418, which also unblocks the only untestable half of §7.4) and an
on-disk store for `kdxd`, which currently forgets everything on exit. The
smallest is `Copy Line`, which never reaches the clipboard because a stale
comment said the clipboard did not exist yet.

**Newly relevant on Linux:** there is still no Windows audio backend in Rust.
The CI half of this is done — **`./ci.sh`** from the repository root runs the
Rust workspace, clippy at `-D warnings`, the `kdxd` no-dependency check, the
"are the generated vectors still what `impl/` generates" check and all 44
Python test files, and `.github/workflows/ci.yml` is four lines that call it.
It skips rather than fails for a target whose std is absent, which is what the
two cross-compilation checks do on a machine with no `rustup`.

Ask for the full list — it is per-item with file:line evidence and a verdict on
each.
