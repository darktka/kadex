# AGENTS.md — Kadex

Working rules for this repository. The project behind it — recovering the
wire protocol of **Haxial KDX** (final release 1.600, 2004; Haxial Software
dissolved 2009) — is described in `README.md` and `protocol.md`.

**The deliverable is `protocol.md`, not code.** A correct, evidence-backed
specification is the thing of lasting value; the Rust implementation exists to
prove it and to be useful. Optimize every change for advancing the spec.

> The recovery artifacts this repository's documents cite — the capture
> corpus, the probe scripts, the analysis tree, and the Python reference
> implementation under `impl/` — live in the project's private working tree
> and are not published here. `protocol.md` says which claims rest on which
> of them.

## Legal basis and boundaries

This is interoperability reverse engineering of abandoned software, protected
under DMCA §1201(f) and Article 6 of the EU Software Directive.

Hard rules that keep it that way:

- **Never copy decompiler output into implementation code.** Not variable
  names, not structure, not "cleaned up" pseudocode. The only permitted
  channel from analysis to implementation is `protocol.md` — prose and
  byte-layout tables.
- **Do not redistribute Haxial binaries in this repo.** They live in a
  gitignored `vendor/` and are supplied by whoever runs the original software.
- **Public servers are read-only, and never a test target.** Public KDX
  servers still exist and are run by hobbyists. Experiments, fuzzers, opcode
  sweeps, bulk or repeated requests and malformed frames go to a server you
  run yourself — only ever there.

  Against a public server, do only what an ordinary user does: connect, browse
  the user, file and news lists, read chat, download a *small* file.

  Never **write anything others can see** — no chat, private messages, news
  posts, uploads, account or folder-access changes, kicks or broadcasts. Never
  **probe**: send only well-formed requests the real client would send, at
  human pace, one session at a time. Use an honest name; do not impersonate
  anyone.

  The risk being managed is not embarrassment — it is taking down someone's
  machine or polluting their community. Read access is worth having: three real
  bugs came from values confirmed against a single 1.620 test server, and only
  a second server exposed them.

## Environment

- The original binaries are 32-bit x86 ELF (Linux builds, circa 2004). Prefer
  them for instrumentation; Windows PE and Mac OS 9 PPC builds also exist.
- Requires `libstdc++5:i386` and 32-bit multiarch to run.
- Default server port is **10700/tcp**. File transfers may use additional
  ports — confirm rather than assume.
- The original client is a GUI app and cannot be watched from a script. Every
  experiment must terminate in a text artifact: a hexdump, a hook log, a
  pcap. If a result can only be confirmed by looking at a window, redesign
  the experiment.

## Working method

Work in explicit hypothesis → experiment → artifact → spec-update cycles.

- State the hypothesis before running anything. One variable at a time.
- The single most productive technique is **controlled differential capture**:
  drive the client to send minimally-different inputs (`A`, then `B`, then
  `AA`, then a 255-char string) and diff the resulting buffers. Length
  fields, counters, and encodings fall out immediately.
- Both ends are available: the vendor server logs the same frames the client
  sends, from the other side.
- Record every capture with: direction, timestamp, the exact action that
  produced it, and the build it came from. An unlabeled hexdump is worthless
  in a week.

### Evidence discipline

Every claim in `protocol.md` carries a confidence tag:

- `CONFIRMED` — reproduced ≥3 times, or read directly from disassembly.
- `LIKELY` — consistent with all evidence, one plausible reading.
- `GUESS` — plausible, untested; names the experiment that would settle it.

Never silently promote a `GUESS`. Never write a spec sentence you cannot point
at a capture for. Unknown bytes stay `??` in layout tables — do not fill them
with inference. Byte order, integer width, and string encoding are unknown
until demonstrated; do not default to assuming big-endian or null-terminated.

## Context discipline

Disassembly and hexdumps will destroy the context window if allowed to.

- Never dump a whole function, whole binary strings output, or a full capture
  into the conversation. Write to a file, then grep and summarize.
- Prefer targeted queries over broad exports.
- At the end of any substantial finding, update `protocol.md` immediately.
  Assume the session ends without warning.

## Repo layout

```
protocol.md              # THE deliverable — the spec
rust/                    # the Rust workspace (see rust/README.md)
docs/                    # prose: the Hotline spec, IRC gateway/relay, themes
docker/kdxd/             # the daemon as a locked-down container
ci.sh                    # everything checkable without a vendor binary
.github/workflows/ci.yml # runs ci.sh
```

## Style

Terse and technical. No hedging filler, no summarizing what was just done at
length. When something is uncertain, say so and name the experiment that
resolves it. When a hypothesis is disproven, record the negative result —
knowing what the protocol *isn't* has cost real time and should not be paid for
twice.
