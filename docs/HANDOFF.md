# Handoff — start here

Reverse-engineering **Haxial KDX** (2004 abandonware) into an open spec plus a
clean-room client. This file is the entry point; everything else is reachable
from it.

## Read in this order

1. **`AGENTS.md`** — the brief and the rules. The rules are not optional; see
   *Ground rules* below.
2. **`protocol.md`** — *the* deliverable. The whole wire protocol, with every
   claim tagged `CONFIRMED` / `LIKELY` / `GUESS`. Treat those tags as load-
   bearing: they have caught several wrong readings, and downgrading one is a
   normal, expected outcome.
3. **`impl/STATUS.md`** — what the implementation covers, plus the event layer
   and the `kdxui` toolkit.
4. **`analysis/findings/negative-results.md`** — dead ends already paid for.
   Read it before re-deriving anything; it will save you hours.
5. **`docker/README-images.md`** — how to rebuild the containers (they are not
   in git and each builds on the last).
6. **`docs/MOVING-TO-LINUX.md`** — only if you are setting this tree up on a new
   machine. It says what to copy (and that 8.3 GB of the 9.3 GB is a build
   directory), which four irreplaceable things are gitignored, and what the
   Linux client needs at run time that macOS gets from a framework.

Before writing or changing a parser, read **Evidence standard** below. The last
handoff shipped a wrong record model with passing tests because it skipped it.

## Ground rules (from AGENTS.md — do not relax these)

* **Clean room.** The only channel from analysis to implementation is
  `protocol.md` — prose and byte tables. Never copy decompiler or disassembler
  output into `impl/`. Constant tables are data, not code, and may ship in
  `impl/kdx/tables/` (precedent: `story.bin`).
* **Public servers: read-only, never a test target.** All experiments, sweeps,
  bulk requests and malformed frames go to the local server in `docker/`.
  Against a public server, behave as an ordinary user: connect, browse lists,
  read chat, download a small file. Write nothing others can see (no chat, PMs,
  news posts, uploads, admin changes) and probe nothing — well-formed requests
  only, human pace, one session. See `AGENTS.md` for the full wording and why.

  Reading a *second* server is valuable: four bugs survived every local test
  because our one test server held the relevant value constant — including the
  transfer opener's user id, which no local experiment could have settled.

  Running the **original client** against a public server, tapped, is also
  within the rule and is the strongest tool available: `TAP=1
  docker/client-mac.sh` records the session to `captures/realclient-cli.log`,
  and one tapped guest download settled a question that a day of hypothesis
  testing had not.
* **Do not redistribute the vendor binaries.** They live in a gitignored
  `vendor/`, and the user supplies them.
* **Every experiment ends in a text artifact.** The client is a GUI that cannot
  be watched live; if a run leaves nothing to read, it proved nothing.

## Where things stand

Recovered and validated against a live server: login (all name lengths), chat,
private messages, news, files (browse/info/upload/download/create/delete/move/
alias/rename), accounts (full CRUD), folder-access ACLs, search, monitoring,
**DCC** (client-to-client) and **voice** (its own connection, SKPK-keyed, 4-bit
ADPCM). `protocol.md` §§1–9.

The key schedule is fully reconstructed, so **`impl/` is standalone**: no vendor
binary, no emulator. `docker/standalone.sh` proves it by logging in from a tree
containing only `impl/`.

Built on top: `impl/kdx/events.py` (background reader, pumped dispatch),
`impl/kdxui/` (our own widget toolkit, no framework widgets) and
`impl/kdx_gui.py`, **a working client**: Connect opens a real `Session`, and the
User List, Chat, File Browser, News and Private-Messages windows are fed by live
server pushes. Verified end to end by `docker/gui_transfer.sh`, which drives the
full `--selftest` (transfers, news, PMs, chat, browse) and yields a PASS;
`captures/gui-live.png` is an earlier connect proof.

### Next step

All windows are wired and the client is usable for everyday use and for
hosting a server. Verified end to end by `docker/gui_transfer.sh`, which drives
every feature through the real input path and passes:

* **Everyday:** connect, user list, chat with multiple **rooms** (list/join/
  leave/create/topic), private messages, news (browse + post), a file browser
  with upload, download, new folder, **rename**, **delete** and **search**,
  plus a transfers list and a local address book.
* **Hosting:** accounts CRUD, **rename account class** (504), folder-access
  ACLs with the privilege grid, **kick** (with ban) and **broadcast**, news
  administration, **server settings** (read and write —
  172 rewrites the whole `%KDXSSTG` blob), **connection** and **process
  monitors**, **change password**, and **empty trash**.
* **Parity windows:** User Info, Invite To Chat, Get Info, Move/Alias, Launch,
  private chats. 19 of the manual's 21 windows exist; the two missing are the
  Voice Controls and Voice Information windows.

**Voice (Tier 2) is under way:** the codec and session layer are implemented and
tested (`kdx/adpcm.py`, `kdx/voice.py`, `impl/STATUS.md`). What remains is audio
capture/playback backends, the two voice windows, and multi-peer mesh — plus
user icons, which are parsed out of every user record but never drawn.

`captures/kdxui-render.png` is the shell; `captures/gui-transfer.png` is the
selftest mid-run.

The remaining protocol work is therefore: TrackerServ (§7, separate binary), the
`{19,18}` ordering inside the folder-privilege table (§7.8), and 422 Volume
Info. The last two each have a **ruled-out hypothesis** recorded in
`negative-results.md` — read those before re-attacking either, especially the
finding that 411 checks the account-class bitmap *before* the folder ACL, which
makes a naive ACL bisection blind.

### Still open (small, all documented in place)

* TrackerServ (700–721) — not KDX Server's protocol at all; needs the separate
  tracker binary. The user has Linux binaries to supply.
* The `{19,18}` ordering inside the folder-privilege table (§7.8) — **not
  settleable through rename at all.** Rename is reachable only via account bit
  0, and that bit bypasses the folder ACL, so no rename test can separate the
  two bits. Needs an operation a non-admin class can perform under ACL control,
  or a direct read of the 411 handler's two guarded field groups
  (`negative-results.md`).
* `422 Volume Info` — the branch condition is now known exactly (§7.3): a kind-5
  object, payload > 2 bytes, and a one-component path. Only the first is
  unreachable on a stock server, which shares one volume. Next step is adding a
  second volume through Server Settings or the `KDXServer.stg` format — putting
  another directory under `Bases/` is not enough.

Captured payloads already saved for testing: `captures/news-606.bin`,
`news-608.bin`, `news-608-long.bin` (the 408-byte-body case).

## Evidence standard (read before writing a parser)

Every rule here was bought with a real defect. They are cheap to follow and the
failures they prevent are silent — wrong output that still looks plausible.

1. **A test vector is bytes the server sent.** Save the payload to `captures/`
   and assert against the file — then **`git add -f` it**, because `captures/*`
   is gitignored. A forgotten `-f` gives tests that pass for you and fail on a
   fresh clone; check with `git ls-files captures/` before you finish, and
   commit every vector a test loads. A test that *builds* a payload from the same
   layout the parser assumes is circular: it passes exactly when the parser is
   self-consistent, including when the model is wrong. If you find yourself
   writing a `build_*` helper in a test, capture instead.
2. **Push every length field past its narrowest plausible width.** A `u8` and
   the low byte of a `u16be` agree for all values under 256, so short test data
   cannot tell them apart. Post a news body over 255 bytes, upload a file over
   64 KB, use a name over 255 characters. Most "it works" results come from data
   too small to discriminate.
3. **Exercise a repeat step at least twice.** One iteration hides the whole
   question of how records are separated — this is how the upload chunk loop
   shipped broken (`negative-results.md`).
4. **Make the walk prove itself: report bytes consumed versus payload length**
   and treat anything but exact as failure. A parser that stops early looks fine
   when you only print the first record.
5. **Vary the input so a wrong stride is visible.** Give test items distinct
   name lengths (2, 5, 9, 3). With equal lengths a wrong record size can walk
   correctly by coincidence.
6. **A per-record heuristic is a symptom, not a solution.** If records seem to
   come in two shapes, or a "plausibility check" is needed to pick a layout,
   suspect a fixed offset error first: a header sized wrongly by N shifts every
   field of the first record by exactly N and makes it look like a different
   structure. Real formats are boring.
7. **`CONFIRMED` requires live bytes.** Reading a handler tells you a shape, not
   that the server uses it. Downgrade rather than assume.

### The recurring failure: a fixture that holds a field constant

Ten fields have now been recorded wrong for the same reason — our single test
server never varied them, so a variable looked like a constant:

| Field | Recorded as | Actually |
|---|---|---|
| User record icon (§6.1) | fixed 512 bytes at `+0x27` | variable, length at `+0x0c` |
| Newsgroup stride (§7.2) | ignores the description | description length at `+0x17` |
| Transfer opener (§7.4) | `byte 40 = 1` | the client's user id |
| File kind (§6.3) | `kind == 2` is a folder | files have bit 0; test that |
| News poster (§7.2) | app name, sender | poster **name**, **login** |
| Chat window info (§6.4) | fixed 51 bytes | `0x24 + 4*members + name` |
| Account info (§7.5) | two strings | three; the third at `+0x7d` |
| Transfer opener id (§7.4) | u32**le** at `[40:44]` | u32**be** at `[37:41]` |
| Opener version (§4.1a) | `1 + (1 << field/4)` | the login's **length** |
| Upload resume (§7.4) | `[8:16]` of the 416 | `u32be` at `+0x04` |

Each was invisible locally: the tests use the same server that created the blind
spot. Two habits catch this class, and both are cheap:

* **Measure every record.** If a parser can compute a record's length, assert it
  equals the payload it was given. Five of the seven above show up instantly as
  a walk that does not land on the end — the account-info one was found exactly
  this way, by comparing computed length against actual for records nobody had
  questioned.
* **Ask what your fixture holds still.** One icon, one empty description, one
  user in the room, one session that is always user id 1. Any length or count
  the fixture never varies is unconfirmed however often it has been seen.

The eighth is the sharpest illustration yet, because measuring the record would
*not* have caught it. A fresh local server numbers its sessions 1, 2, 3…, and
any id below 256 has one significant byte, which lands on the same offset
whether the field is a big-endian u32 at 37 or a little-endian u32 at 40. The
two encodings are byte-identical for every value a local server can produce.
Downloads therefore worked perfectly locally and failed on every public server,
and a day went into eliminating keys, ids, session words and server policy
before the original client was finally captured downloading from such a server
— its session was user 975 and the answer was on the wire in one line. When a
field cannot be varied locally, drive the **original client** against the
environment that varies it; that capture is worth more than any number of
hypotheses tested against the server that created the blind spot.

### Case study: the 608 news record (2026-08-16)

Worth reading once, because everything above failed at the same time.

A previous session corrected two real errors in the news parsers (the 606 name
offset, and the 608 message count at `+0x0c` rather than `+0x04`), added
regression tests, and reported a live `PASS` from the GUI selftest. All of that
was true. The record model was still wrong.

It described **two** record shapes — one for user posts, plus a "laxer" one for
the stock Welcome post — chosen at runtime by a content-sniffing plausibility
check. In fact there is one shape: treating the payload header as `0x28` bytes
consumes the first record's timestamp, flag and id, which shifts that record's
fields by exactly `0x18`, so `+0x18/+0x1c/+0x20` present as `+0x00/+0x04/+0x08`.
The header is `0x10` bytes and Welcome is just message id 1 (§7.2).

Why nothing caught it:

* the regression tests built their payloads with the parser's own model, so they
  asserted the model against itself (rule 1);
* every body posted was under 256 bytes, where a `u8` at `+0x19` and the `u16be`
  at `+0x18` are indistinguishable (rule 2);
* the fallback made the misalignment *work*, which read as evidence for it
  (rule 6).

The cost was not cosmetic. A 408-byte post truncated to 152 (`408 & 0xff`),
desynchronised the walk, turned the next message into binary garbage and lost
the one after it — i.e. the first realistic news post would have broken the
window. `impl/tests/test_news_parsers.py` now runs on captured bytes, and the
live selftest posts 408 bytes and asserts it comes back whole.

## Definition of done for a wired window

1. It renders (a screenshot artifact, held on screen long enough to capture).
2. A step in `kdx_gui.py --selftest` drives it through the **real input path** —
   clicks routed by `Desktop` hit-testing, text typed key by key — and prints
   the resulting widget contents, so the step fails on wrong behaviour and not
   only on an exception.
3. That step runs green in `docker/gui_transfer.sh` against a live server.
4. Any parser it needed is covered by a captured-bytes test.
5. `protocol.md` carries whatever the wiring taught, with confidence tags, and
   `impl/STATUS.md` says what is wired.

## Working method that has held up

Hypothesis → experiment → artifact → spec update, in small commits. Prefer, in
order: **active probing** with the clean-room client (fast), **handler-RE** when
a probe is refused (tells you the shape), **GUI capture** of the real client when
a format is too structured to guess (decisive, but slow and fiddly).

A fourth technique earned its place this session: **differential MITM**. Put the
original client and the original server either side of a proxy that speaks the
protocol, then swap exactly one message for yours. It attributes a failure to a
field instead of leaving you to reason from one side; `tools/mitm/` is the
harness and its README lists the modes.

Its lesson is worth more than the harness: **judge from the wire, never from the
screen.** Counting error dialogs on the virtual display looked reliable and
silently inverted once a stale dialog survived a run, which sent a day of
reasoning after the wrong field. A satisfied client sends application traffic
within milliseconds of the accept; a refusing one sends nothing and closes. That
signal cannot be poisoned by leftover window state.

Recurring shapes worth knowing before you start:

* Many `Set X` requests take the record their matching `Get X` returns —
  fetch-modify-send (504, 220, 511).
* A second connection whose key is handed over in-band on the encrypted primary
  link appears twice: file transfers (§7.4) and voice (§9.2).
* The message-name table lists what the *suite* defines, not what this binary
  routes. Check an opcode is dispatched before probing it (404/406/408 and the
  tracker opcodes are catalog-only).

## Sources worth mining

Haxial's own website is archived and turns out to be a better oracle than our
test server, because it describes what the format is *designed* for rather than
what one server happens to contain. `web.archive.org` is blocked to the fetch
tool but reachable with `curl -sSL`:

```sh
curl -sSL "https://web.archive.org/web/2008id_/http://www.haxial.com/errors/"
```

Already paid for itself three times: the product page's *"Unicode"* line (we
were decoding latin-1), its *"64-bit file sizes"* claim (we read a `u32`, and a
5 GiB file proved it), and the **error page**, which gives the `major/minor`
codes that type-1 frames carry — `1/20` is *Access Denied*
(`analysis/haxial-site/errors.txt`). Pages not yet mined: Version History,
the encryption and voice "More Info" pages, Account Classes, Getting Started.

## Traps that have cost real time

* **`set -e` in a harness plus a command that legitimately exits non-zero**
  (`xdotool` finding no window) aborts the run mid-way and leaves a truncated
  log that reads like a crash. Several "failures" were only this.
* **Replacing a marker-to-marker slice deletes whatever sits between the
  markers.** This has silently removed neighbouring functions three times, each
  caught only by a test that happened to cover them — once it removed 35 of
  them. Run `python3 tools/check_defs.py <file>` after any bulk edit; it diffs
  the definition list against HEAD.
* **Stale artifacts.** A crashed script leaves the previous run's log in place;
  read timestamps before trusting output. One hypothesis went untested for a
  whole cycle because of this.
* **`socket.timeout` is a subclass of `OSError`** — treating `OSError` as a
  disconnect kills a reader thread on the first idle timeout.
* **Section mapping.** `.data` and `.rodata` have different vaddr→file offsets in
  `KDXServer.lexe`; extracting a `.data` table with the `.rodata` offset yields
  silent zeros and makes correct formulas look wrong.
* **Zero constants vanish.** A chain whose constant is 0 compiles without the
  `xor`, so a parser keyed on that instruction silently drops entries.
* GUI renders and Wine runs take **minutes** under i386 emulation — background
  them, and make the app self-report (`mapped=`, item counts) so a black
  screenshot can be told from a window that never opened.
* **A green selftest bounds what was tested, not what works.** Every step here
  passed while the news parser truncated long bodies, because the step posted 28
  bytes. When a step passes, ask what input it used.
* **Reported results are claims until reproduced.** Both agents on this project
  have written accurate commit messages around an inaccurate model. Re-run the
  harness and read the bytes rather than trusting the summary — including your
  own from earlier in a session.
* **A green selftest can skip its own steps.** `_find_button` searches every
  window; when two windows share a button label ("New...", "Delete", "Save"),
  the click lands in the wrong window, the intended dialog never opens, and the
  `if win is not None:` guard silently drops the step while the verdict stays
  green. Scope button lookups to the window under test (`next(n for n in
  _walk(win) ...)`), print whether each dialog opened, and let a missing dialog
  fail the run. Step `[4g]` shipped this way once.
