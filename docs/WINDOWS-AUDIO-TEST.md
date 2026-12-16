# Running the audio check on Windows

KDX's Windows sound backend was written from Microsoft's documentation and has
never run on a Windows machine. This is the five-minute test that settles it.
You do not need to know anything about KDX, and it installs nothing.

## What you need

* A Windows PC with speakers and a microphone (a laptop's built-in ones are
  fine, and so is a virtual machine with sound passed through).
* **Python 3** — if `python --version` in a Command Prompt prints a version,
  you have it. Otherwise get it from python.org and tick *Add python.exe to
  PATH* in the installer.
* The `impl` folder from this project. Nothing else, and no packages.

## What to do

1. Open a Command Prompt in the folder that contains `impl`.
2. Run:

       python impl\audio_check.py

3. It plays about two seconds of tone (two notes, rising), then records you for
   two seconds — **say something** — then plays your voice back.
4. It writes `impl\audio-check.txt`. Send that file back, and say in your own
   words what you actually heard:
   * Did you hear the two notes?
   * Did you hear yourself afterwards, and was it intelligible or was it
     distorted, chopped, too fast or too slow?

That second part matters as much as the file. The check can prove the device
took the audio away at the right speed; only a person can say whether it
sounded like anything.

## If it goes wrong

Send the output anyway — a failure is a result. Two known-uninteresting cases:

* **"carries sound, not silence  NO"** usually means Windows has not given
  Python permission to use the microphone (Settings → Privacy & security →
  Microphone), or the mic is muted. Fix that and run it again if you like.
* **"no audio backend at all"** means Python could not load `winmm`, which
  would be worth knowing about — send that too.

## First hardware result (2026-08-27)

It has now been run — on Windows 11, Python 3.14.7, through an RDP session with
audio redirected (`/sound /microphone`), which gives Windows working playback
and capture devices without a QEMU sound card. **The winmm backend works.**

`audio_check.py` reported:

    backend: winmm, 11025 Hz mono
    [1] output: plays at the device rate   yes  11761 frames/s   (both notes heard)
    [2] input:  carries sound, not silence yes  peak 32768
                reads at the device rate   NO   22050 frames in 2.98s
    [3] round trip: correlation 0.977

The one red mark — capture "reads at the device rate: NO" — is a *delivery
timing* miss, not a data miss: it collected exactly the right amount of audio
(22050 = 2.0 s) with the right content, just ~1 s slower than real time in a
single large blocking read. A follow-up streaming probe settled what that ~1 s
was:

    time to first chunk: 0.219s
    steady rate after first chunk: 11165 frames/s (device is 11025)
    excess wall-clock over the audio's own duration: 0.14s over 6s
    buffers arriving every ~93 ms

So capture delivers **in real time**; the ~1 s was a one-time startup latency on
the RDP-redirected microphone channel, not a backend rate error. On a local
(non-RDP) microphone that startup is lower, and it does not affect a running
call either way. Both reports are in `captures/rust-windows-audio/`.

**What this leaves open.** The Rust client still has no `audio_win.rs` — only the
Python backend has been validated. But the design is now proven on hardware
(winmm waveOut/waveIn, a small ring of buffers, 11025 Hz mono s16le), so a Rust
port has a reference that works rather than a blind one. The one thing this
setup cannot fully clear is the RDP-startup caveat above; a physical Windows box
or a QEMU audio device with host passthrough would.

## The Rust backend now runs on Windows too (2026-08-27)

The Rust client gained `rust/kdx-gui/src/audio_win.rs` — the winmm backend the
Python validated, ported — and it was **compiled and run on the same Windows 11
VM**, not left blind. Toolchain: rustc 1.98 with the `x86_64-pc-windows-gnu`
target (bundles its own linker; no Visual Studio). A standalone `winmm_check`
harness builds a verbatim copy of the module and exercises it:

    backends available: true
    playback  drained at the device rate                              PASS
    capture   first sample 0.242s; 11089 Hz (device 11025)            PASS

Two bugs surfaced only by that compile+run — a `Send` hole around the raw
pointers in `WAVEHDR` (the pump thread couldn't take the buffer list), and a
measurement artifact from writing one monolithic buffer — both now fixed. See
`captures/rust-windows-audio/rust-winmm-check.txt`. What's left is wiring
`audio_win` into an actual GUI call; the backend is done and proven.

## The whole client compiles for Windows (2026-08-27)

Beyond the audio backend, the full `kdx-gui` crate was built for Windows in the
VM to confirm nothing else blocks a Windows port. With the
`x86_64-pc-windows-gnullvm` target, **every crate compiles — winit,
`windows-sys`, `kdx-ui`, `kdx-net`, `kdx-proto` and `kdx-gui` itself.** The
Unix-only pieces (the pipe audio backends, `pactl`, the clipboard/URL helpers)
are all `#[cfg]`-gated or spawn helpers that simply aren't found on Windows, so
none of them break the build.

The one thing not completed here is the final **link** of the `.exe`, and it is
a toolchain-provisioning matter, not a code gap:

* the default `x86_64-pc-windows-gnu` target needs a full MinGW-w64 (rustup's
  bundled `dlltool` cannot spawn `as` from the minimal self-contained set);
* the `gnullvm` target compiles cleanly but its default linker is
  `x86_64-w64-mingw32-clang`, which comes from **llvm-mingw**.

To finish a Windows build locally, install one of:

* **llvm-mingw** (portable, ~200 MB) and build with
  `cargo build --target x86_64-pc-windows-gnullvm` — it provides the clang/lld
  driver gnullvm expects; or
* **MinGW-w64** (e.g. WinLibs, ~244 MB) and build with the default
  `x86_64-pc-windows-gnu` target.

Either produces the executable; the compile is already proven clean. The audio
backend does not need any of this — `winmm_check` links against `winmm`
directly and ran on hardware.
