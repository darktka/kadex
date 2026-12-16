> **New here?** Read [docs/HANDOFF.md](docs/HANDOFF.md) first — it gives the
> reading order, current state, and the traps worth knowing.

# AGENTS.md — KDX Protocol Recovery Project

## What this project is

Recovering the wire protocol of **Haxial KDX** (final release 1.600, 2004; Haxial
Software dissolved 2009) with the goal of producing an open, documented
specification and a modern interoperable implementation.

No public protocol documentation exists. The protocol is fully encrypted on the
wire. Everything here is being recovered from first principles.

**The deliverable is `protocol.md`, not code.** A correct, evidence-backed spec is
the thing of lasting value; implementations follow from it trivially. Optimize
every session for advancing the spec.

## Legal basis and boundaries

This is interoperability reverse engineering of abandoned software, protected
under DMCA §1201(f) and Article 6 of the EU Software Directive.

Hard rules that keep it that way:

- **Never copy decompiler output into implementation code.** Not variable names,
  not structure, not "cleaned up" pseudocode. The only permitted channel from
  analysis to implementation is `protocol.md` — prose and byte-layout tables.
- Analysis artifacts live in `analysis/`. Implementation lives in `impl/`. When
  writing in `impl/`, work from `protocol.md` alone.
- Do not redistribute Haxial binaries in this repo. They are fetched by
  `scripts/fetch-binaries.sh` and live in `vendor/` (gitignored).
- **Public servers are read-only, and never a test target.** Public KDX servers
  still exist and are run by hobbyists. Experiments, fuzzers, opcode sweeps,
  bulk or repeated requests and malformed frames go to the local server in
  `docker/` — only ever there.

  Against a public server, do only what an ordinary user does: connect, browse
  the user, file and news lists, read chat, download a *small* file.

  Never **write anything others can see** — no chat, private messages, news
  posts, uploads, account or folder-access changes, kicks or broadcasts. Never
  **probe**: send only well-formed requests the real client would send, at human
  pace, one session at a time. Use an honest name; do not impersonate anyone.

  The risk being managed is not embarrassment — it is taking down someone's
  machine or polluting their community. Read access is worth having: three real
  bugs came from values confirmed against a single 1.620 test server, and only a
  second server exposed them.

## The core problem

KDX encrypts the connection from the first bytes. Passive packet capture yields
nothing structural — no field boundaries, no opcodes, just high-entropy noise.

Therefore: **the crypto must be lifted out of the binary before any protocol
analysis is possible.** Do not spend time trying to infer structure from
ciphertext. The critical path is:

1. Find the function that encrypts outbound buffers.
2. Hook its *input*. That is plaintext ground truth, with no cryptanalysis needed.
3. Everything downstream is ordinary format recovery.

The encryption is custom (Adam Hinkley's own, not a stdlib). Its identity,
key exchange, and whether it is stream or block are **unknown** — treat any
assumption about them as a hypothesis requiring evidence.

## Environment

- Targets: `KDXServer.lexe`, `KDXClient.lexe` — 32-bit x86 ELF, circa 2004.
  Windows PE and Mac OS 9 PPC builds also exist; **prefer the Linux binaries**,
  they are by far the easiest to instrument.
- Requires `libstdc++5:i386` and 32-bit multiarch. Use `docker/` for a
  reproducible box; never rely on host state.
- Default server port is **10700/tcp**. File transfers may use additional ports —
  confirm rather than assume.
- The Client is a GUI app. **You cannot see it.** Every experiment must terminate
  in a text artifact: a hexdump, a hook log, a pcap. If a result can only be
  confirmed by looking at a window, redesign the experiment.

### Tooling

`rizin`/`radare2`, Ghidra headless (`analyzeHeadless`) for decompilation, `frida`
for dynamic hooks, an `LD_PRELOAD` shim for socket-layer capture, `gdb -x` for
scripted breakpoints, `strace`/`ltrace` for cheap first looks. Python for
harnesses and the eventual implementation.

Run gdb and Frida **non-interactively** (batch scripts, `-o` output files).
Interactive sessions do not survive well here.

## Working method

Work in explicit hypothesis → experiment → artifact → spec-update cycles.

- State the hypothesis before running anything. One variable at a time.
- The single most productive technique is **controlled differential capture**:
  drive the client to send minimally-different inputs (`A`, then `B`, then `AA`,
  then a 255-char string) and diff the resulting buffers. Length fields, counters,
  and encodings fall out immediately.
- Both ends are available. Instrument the *server* too — it sees the same frames
  from the other side and its logging is already text-based.
- Record every capture with: direction, timestamp, the exact action that produced
  it, and the build it came from. An unlabeled hexdump is worthless in a week.

### Evidence discipline

Every claim in `protocol.md` carries a confidence tag:

- `CONFIRMED` — reproduced ≥3 times, or read directly from disassembly.
- `LIKELY` — consistent with all captures, one plausible reading.
- `GUESS` — plausible, untested. Must name the experiment that would settle it.

Never silently promote a `GUESS`. Never write a spec sentence you cannot point at
a capture for. Unknown bytes stay `??` in layout tables — do not fill them with
inference. Byte order, integer width, and string encoding are unknown until
demonstrated; do not default to assuming big-endian or null-terminated.

## Context discipline

Disassembly and hexdumps will destroy the context window if allowed to.

- **Never** dump a whole function, whole binary strings output, or a full capture
  into the conversation. Write to a file in `analysis/`, then grep and summarize.
- Prefer targeted queries (`rizin -qc 'pdf @ sym.foo'`) over broad exports.
- Capture files go in `captures/`, gitignored above 1 MB.
- At the end of any substantial finding, append to `protocol.md` immediately.
  Assume the session ends without warning.
- Keep a running `analysis/open-questions.md`. Start each session by reading it.

## Repo layout

```
protocol.md              # THE deliverable — the spec
analysis/
  open-questions.md      # read this first, every session
  findings/              # per-topic notes, one file per subsystem
  ghidra/                # decompiler output, never copied into impl/
captures/                # labeled hexdumps and pcaps (gitignored if large)
tools/
  preload/               # LD_PRELOAD send/recv shim
  frida/                 # hook scripts
  harness/               # scripted client/server drivers
docker/                  # 32-bit test environment
impl/                    # clean-room implementation, written from protocol.md only
vendor/                  # original binaries (gitignored, fetched by script)
```

## Phases

Do not start a phase before its predecessor's exit criteria are met. Skipping
ahead here produces confident nonsense.

**Phase 0 — Environment.** Server and client running in Docker, client connecting
to local server, reproducible from a clean checkout.
*Exit:* `docker compose up` yields a working session, documented.

**Phase 1 — Socket-layer capture.** `LD_PRELOAD` shim over `send`/`recv`/
`read`/`write` logging length, direction, timestamp, and ciphertext.
*Exit:* a labeled ciphertext transcript of a full login-chat-logout session.

**Phase 2 — Crossing the crypto boundary.** Walk the call stack up from the socket
write to find the encryption wrapper; hook its plaintext input.
*Exit:* the same session captured as plaintext. **This is the project's crux — most
effort belongs here.**

**Phase 3 — Frame format.** Header layout, length encoding, message type field,
framing of multiple messages per TCP segment.
*Exit:* a parser in `tools/harness/` that splits a plaintext transcript into typed
frames with zero unexplained bytes.

**Phase 4 — Handshake and authentication.** Key exchange, password handling, the
pre-encryption preamble if any.
*Exit:* spec sufficient to describe every byte before the first application message.

**Phase 5 — Message catalog.** Systematic enumeration: chat, PM, news, user list,
file listing, transfers, admin ops. Drive each feature deliberately from the GUI
and capture it.
*Exit:* `protocol.md` covers every message a normal session produces.

**Phase 6 — Implementation.** Client library first, in `impl/`, written from
`protocol.md` only. Differential-test against the real server: if the spec is
wrong, the handshake fails and you learn something.
*Exit:* an independent client that logs in, chats, and lists files.

## Style

Terse and technical. No hedging filler, no summarizing what was just done at
length. When something is uncertain, say so and name the experiment that resolves
it. When a hypothesis is disproven, record the negative result in
`analysis/findings/` — knowing what the protocol *isn't* has cost real time and
should not be paid for twice.
