# Haxial KDX — Wire Protocol Specification

Status: **early**. Recovered by clean-room reverse engineering of the Linux
builds. Every claim carries a confidence tag per `AGENTS.md`:

- `CONFIRMED` — reproduced ≥3 times, or read directly from disassembly.
- `LIKELY` — consistent with all evidence, one plausible reading.
- `GUESS` — plausible, untested; names the experiment that would settle it.

Claims here come from two sources: static analysis of the binaries, and live
captures of a real client talking to a real server (§6).

> **Where the evidence lives.** This repository publishes the specification
> and the Rust implementation. The recovery work that produced the evidence —
> the capture corpus, the probe scripts it cites (e.g. `loginsweep.py` at §4,
> `bitprobe.py` at §7.5, `serve.py` at §7.7a), the analysis tree and the
> original Python reference implementation under `impl/` — is not part of this
> repository. A citation such as `impl/kdx/handshake.py` or
> `captures/rust5/...` names a file in that private working tree; the claim it
> supports was reproduced against live servers and the bytes were verified
> before the tag was written. Static analysis is
authoritative about *what the code does* and silent about *what the bytes on the
wire look like* — where a claim rests on one and not the other, the tag says so.

### How a tag is earned — vary the condition before writing `CONFIRMED`

Five entries in this document have been falsified by a single round of probes,
and four of the five failed in exactly the same way: **a value was read from
captures that all shared one condition, and written down as a constant.**

- §7.4's *64 KiB block size*. Every file this project had ever downloaded was
  64 KiB or smaller, so the one-frame rule and a chunking rule produced the
  same bytes. The condition never varied was **the file size**; every download
  over 64 KiB failed against the real client.
- §7.6's newsgroup access masks, tagged `CONFIRMED` from how the field *looked*
  in one stock server's record — the one record where the right reading and the
  wrong one agree. The condition never varied was **the writer**: no vendor
  client had ever been watched writing one. It locked a newsgroup's own creator
  out of it.
- §7.2's 608/610 record `+0x08`, written down as *"1 in all nine captured
  records"*. All nine came from **group id 1**, where a constant 1 and the group
  id are the same four bytes. It froze the News window of every client a post
  was pushed to, for the life of the connection (§7.6).
- The fourth is a different animal, and §7.6 names it: a bare *"unrecovered — no
  613 from a real server has been captured"*, under no tag, with no experiment
  beside it, recovered by one probe in under a minute.
- §7.5's **account record**, which failed five ways at once and every one of them
  this way. `+0x10` was *"the permission bitmap (second copy)"* — no capture had
  ever carried two **different** bitmaps, and it is an override mask. `+0x76` was
  *"an account-type flag `0x02`"* — every account ever captured was **class 2**,
  and it is the class id. `+0x7d` was *"the creator"* — every server had one
  **administrator**, and it is the last modifier. The 513's second string was
  *"the class"* — on a stock server the accounts' **real names** are their class
  names. The 513's first timestamp was *"created"* — nothing in any capture had
  ever been **edited**, and it is modified. In each of the five the wrong reading
  and the right one produce identical bytes under the condition nobody varied.

The rule this document holds itself to, alongside §7.6's **no bare "unknown"**:

**Before a reading is tagged, name the condition that could make it a
coincidence, and vary that condition.** A field that reads as a small constant
is the dangerous case, because a small constant looks like an id, a count, a
version and a flag all at once: `1` is also group 1's id, `0` is also an empty
group's post count, `0x10000` is a socket write as well as a frame that never
got bigger. Vary the group, the size, the account, the class, the number of
records — whichever would move the field if the reading is wrong — and **say in
the entry which conditions were varied**, as §7.2's `+0x08` entry now does with
three groups of three different ids. Where only one condition has been sampled
the tag is `LIKELY` at best, and the entry carries the run that would settle it.

A round-trip test cannot stand in for this. Our own writer and our own reader
agree on any shape at all, including a wrong one; the 610 of §7.6 round-tripped
green through this tree's tests for as long as it was broken on the wire.

## 0. Subject binaries

| File | Version string | Notes |
|---|---|---|
| `KDXServer.lexe` | **1.620** | ELF 32-bit LSB x86, SYSV, dynamically linked, stripped |
| `KDXClient.lexe` | **1.620** | ELF 32-bit LSB x86, stripped; also needs `libX11.so.6`, `libgcc_s.so.1` |
| `KDXServer.exe` | **1.600** | PE32, Windows |
| `KDXClient.exe` | **1.600** | PE32, Windows |

`CONFIRMED` — the Linux pair are both **1.620** and the Windows pair are both
**1.600**; none of the four contains the string `beta` in any case. So the
captures in §4 and §6 are a **version-matched 1.620 client against a 1.620
server**, not a mismatched pair.

This corrects two earlier errors in this document: the client version was
recorded as "not surfaced in strings" (it is present — the earlier grep was
simply inadequate), and the brief's "final release 1.600" was recorded as
unverified when in fact 1.600 is exactly what the Windows builds report.

`GUESS` — the *distribution* story behind those numbers. Download filenames
reported by the project owner (`KDXServer1620-Lnx.zip` but
`KDXClient-Lnx-beta5.tar.gz`, against `KDXClient1600`/`KDXServer1600` for Windows
and Mac) suggest 1.600 was the last cross-platform release and 1.620 a
Linux-only continuation, with the Linux client only ever shipping as a beta. The
binaries cannot confirm this — a beta package may perfectly well contain a
build stamped with its target version — and no packaging metadata survives in
`vendor/`. Recorded because it affects how representative the Linux pair is,
not because it is established.

*Experiment worth running before Phase 5:* drive the **Windows 1.600 client**
against the 1.620 Linux server under Wine and compare the handshake. Identical
44/36/44/44 would demonstrate protocol stability across both a version gap and a
different compiler, which is materially stronger than anything shown so far. A
difference is better found now than during message-catalog work.

`CONFIRMED` — Default listen port is **10700/tcp**; the console `setport`
command validates the range 1–65534 and its usage text reads `setport 10700`.
Separate, independently configurable **alternate** and **file transfer** port
numbers exist, both of which can be left unset.

`CONFIRMED` — **file transfers use the control port by default.** The vendor
documentation (1.520, `vendor/Documentation.pdf`) states that the File Transfer
Port Number box is normally left empty, "and then file transfers (downloads and
uploads) are conducted on the same port as above". An earlier draft here said
transfers do *not* necessarily share the control port — the reverse of the
default. The alternate port is a second *listening* port for the same service,
not a second channel.

## 1. Message type codes

`CONFIRMED` — The server contains a function that maps an integer message type
code to a human-readable name. It is a dense C switch:

```
mov  eax, [ebp+8]              ; message type code
cmp  eax, 0x453                ; 1107
jnbe <default>                 ; -> "Unknown!"
jmp  dword [eax*4 + 0x080abc6c]
```

Each jump target is a two-instruction stub (`mov eax, <string>` / `jmp
<epilogue>`). Decoding all 1108 slots yields **164 assigned codes**, 944
defaulting to `"Unknown!"`, and zero unrecognised stubs. No code is assigned
twice.

The valid range is therefore **0 … 1107**, and 1107 is itself the highest
assigned code (`Folder Access List`) — the bound and the catalog agree exactly.

`CONFIRMED` — These integers are the message-type field carried on the wire.
Three independent lines of evidence:

1. **The client agrees exactly.** `KDXClient.lexe` contains its own dispatch of
   the same shape (table `0x08126a8c`, bound **1107**, 944 default slots). Decoded
   separately, it yields **164 assigned codes with identical values and identical
   names** — zero discrepancies in either direction. Two independently-compiled
   binaries encode the same mapping.
2. **Live capture.** The frame builder was hooked before encryption (§6): a frame
   emitted with type `101` carried the connected user's name, and one with type
   `105` carried the server's name — matching `User List` and `Server Info`.
3. The codes fall into deliberate decimal groups:

| Range | Subsystem |
|---|---|
| 100–117 | identity, user list, server info, ping/pong, addressing |
| 140–143 | connection monitor |
| 150–155 | user administration, broadcast |
| 170–175 | server settings, shutdown, upgrade |
| 180–191 | session lifecycle: login, disconnect, transfer start/finish |
| 200–223 | chat (public and private) |
| 300–301 | private messages |
| 400–423 | file and folder operations, transfers |
| 450–453 | catalog generation, file search |
| 502–515 | accounts and account classes |
| 550–551 | own-password change |
| 600–614 | newsgroups / news messages |
| 700–721 | tracker and tracker-server settings |
| 800–804 | process monitor |
| 900–905 | remote view display (screen/mouse/keyboard) |
| 1000–1003 | voice |
| 1100–1107 | folder access control |

A hand-assigned decimal scheme with round-number group boundaries is what a
human designer produces; a misdecode would produce noise.

The client-side catalog is `analysis/findings/opcodes-client.txt`.

The on-wire width and byte order of the type field are settled in §3.1: a
big-endian `u32` at header offset `0x04`.

The full catalog is `analysis/findings/opcodes-server.txt`, regenerated by:

```
python3 tools/harness/decode_opcode_table.py \
    vendor/KDXServer.lexe 0x80abc6c 0x453 0x804a310
```

### 1.1 Notable entries

- **117 `SKPK`** sits between `Your Address` (116) and the connection-monitor
  block. It is the only cryptic name in an otherwise plainly-named catalog, and
  it lives in the low identity/session range where a key exchange would occur.
  `GUESS` — expands to something like *Session Key / Public Key*. This is the
  highest-value single lead for Phase 4. *Experiment:* find its handler and
  check whether it runs before the encryption layer engages.
- **112** has no name in either binary's name table — a real hole in an
  otherwise contiguous 100–117 run — and this entry read that as a message
  retired between versions. **It is not retired.** 112 is in the server's
  *request router* (`analysis/router-map.json`) and a stock server answers it,
  with a pushed 107 Server Greeting (§7.10): it is **Get Server Greeting**, sent
  by the vendor client's *Commands → server → Show Greeting*. The name table and
  the router are different tables and only the name one has the gap, which is
  presumably also why the client's complaint about an unanswered 112 reads
  `Operation: Unknown!` — `Unknown!` is that table's default string. A missing
  *name* is evidence about naming and not about whether an opcode is live.
- **514 `Account Changed`** is in both binaries' catalogs and has **never been
  seen on a wire**, while its neighbour **515 `Account Deleted`** is live and is
  the *only* answer a successful 508 gets (§7.5). Being in the catalog is not
  evidence that a server emits it, just as a missing *name* was not evidence that
  112 was retired: the name table, the router and what a running server actually
  pushes are three different things.
- `Download File` / `(R)` / `(D)` and `Upload File` / `(R)` / `(D)` / `(C)`
  suffixes imply a multi-stage transfer handshake with distinct sub-messages.
- Codes exist for remote screen view, keyboard and mouse injection (900–905) and
  process kill (804). KDX shipped with remote-administration capability.

## 2. String literal encoding

`CONFIRMED` — *In the binary's static data*, Haxial string literals are stored
as `[len:u8][chars][NUL]`:

```
00064dbd: 04 4e 6f 6e 65 00                 .None.
00064dc3: 0c 53 65 74 20 49 64 65 6e ...    .Set Identity.
```

Both a leading count byte and a trailing NUL are present, so the form is
redundant and readable either way.

`GUESS` — that the *wire* protocol uses the same length-prefixed convention.
This is suggestive, not evidence: a program's internal literal format need not
be its serialisation format. Per `AGENTS.md`, string encoding stays unknown
until demonstrated. *Experiment:* in the first plaintext capture, send the
chat strings `A`, `AA`, and a 255-character string, and diff — a `u8` length
prefix will saturate or roll over at 255, a `u16` will not, and a NUL-terminated
form will show neither.

The single-byte count caps a literal at 255 bytes, which would be an odd limit
for chat text or news post bodies. If the wire form is length-prefixed, it is
probably a wider count.

### String encoding

`CONFIRMED` — **strings are UTF-8.** A public server's User List carries the
name `BH@K§_ita™ [ø] - MBP`, whose bytes decode cleanly as UTF-8 and are
mangled by latin-1; the same user's status line does too. Length fields count
**bytes**, not characters, so parsing is unaffected — this matters for display
and for encoding.

Verified in both directions against a live server: an identity, a chat message
and a newsgroup name containing `é`, `™` and `ø` all round-trip exactly.
`impl/` decodes with `messages.text()` (UTF-8, falling back to latin-1 for
8-bit text from older clients) and encodes with `messages.wire()`.

Note that latin-1 is not merely wrong here but unusable on the send side: it
raises for any character above U+00FF, so a chat message containing `™` would
have thrown rather than sent.

## 3. Frame format

Recovered by reading the server's outbound frame builder, `0x080863b4` — the
function called from 49 sites across the application layer, which writes the
header, encrypts, and calls the socket send wrapper `0x08098104`. §3 was derived
from disassembly and has since been corroborated by plaintext capture (§6).

**Scope:** this framing applies from the fifth message of a connection onward.
The four opening messages use a different, still-unrecovered path — see §4.1.

### 3.1 Header

`CONFIRMED` — a **16-byte header** is written at the head of the buffer, then
the header and payload are encrypted together.

| Offset | Width | Encoding | Field |
|---|---|---|---|
| `0x00` | 4 | u32 **big-endian** | `??` — see §3.3 |
| `0x04` | 4 | u32 **big-endian** | **message type** (the §1 catalog) |
| `0x08` | 2 | u16 **big-endian** | outer-loop counter — see §3.3 |
| `0x0a` | 2 | u16 **big-endian** | `??` — zero in all samples |
| `0x0c` | 4 | u32 **big-endian** | **payload length**, before padding |

`CONFIRMED` — the header is **uniformly big-endian**. The fields at `0x00`,
`0x04` and `0x0c` are each assembled by an explicit four-step byte swap
(`shl 8` / `and 0xff0000` / `shr 0x18` / `shl 0x18` / `or`) before the store,
which on a little-endian host is exactly a host-to-big-endian conversion. This
settles the byte-order question that §1 had left open — it is **not** an
assumption.

The field at `0x08` is big-endian too, by a cheaper route: it is stored as a
little-endian dword of `counter << 8`, and for `counter < 256` that lays down the
bytes `00 counter 00 00`, so the big-endian `u16` at `0x08` reads back as
`counter` exactly. The shift *is* the byte swap. Reading the field as two
big-endian `u16`s therefore keeps the whole header consistently big-endian, with
no mixed-endian special case.

`CONFIRMED` — the field at `0x04` is the message type. The builder's second
argument is stored there, and decoding the constant passed at 31 of the 49 call
sites yields 27 distinct values, **every one of which is a valid opcode** from
the §1 catalog: `User List` (101), `Server Info` (105), `Pong` (109),
`File List` (401), `Account Info` (510), `Folder Access List` (1107), and so on.
All 27 are server→client responses or notifications and none is a request —
precisely what the server's transmit path should emit. The catalog of §1 and the
header field corroborate each other.

### 3.2 Encryption and padding

`CONFIRMED` — the payload is padded so that header+payload is a multiple of
**16 bytes**, then encrypted in **16-byte blocks**:

```
nblocks = len >> 4
for each block:  cipher(ctx, dst, src, flag)   ; ctx = connection + 0x4d4
```

The payload cipher entry point is `0x0806565c` (§5.1) and its context lives at
offset `0x4d4` inside the connection object.

`CONFIRMED` — **the 16-byte header is encrypted by a *different* function from the
payload.** The frame builder calls an indirect method `conn->[0x08](header, 1)`
for the header block, then `0x0806565c` in a loop for the payload blocks. Proof
by capture (`captures/session-fp.log`): for one type-101 frame, encrypting the
known plaintext payload block with §5.1's cipher reproduces the wire payload
block exactly, but the wire *header* block decrypts to a value that is not the
plaintext header and is near-identical across frames of different message types —
so the header does not go through §5.1's cipher. An earlier draft's "header is
encrypted as the first block" (with the same cipher) was wrong.

`CONFIRMED` — the header cipher is `0x0804a510`, a small **keyless** routine
(fixed constants, no key material). Recovered in full and validated against
captured plaintext/wire header pairs (`captures/session-hc.log`). Working on the
four big-endian header words `p0..p3` (§3.1):

```
encode (server, flag=1):
    wire0 = ror(p1, 19) ^ 0x6e7dfd34
    wire1 = rol(p2, 26) ^ 0xe152da04
    wire2 = rol(p0,  7) ^ 0xa95a759b
    wire3 = ror(p3,  3) ^ 0x06992e25
    (wire words written big-endian)

decode (inverse):
    p1 = rol(wire0 ^ 0x6e7dfd34, 19)
    p2 = ror(wire1 ^ 0xe152da04, 26)
    p0 = ror(wire2 ^ 0xa95a759b,  7)
    p3 = rol(wire3 ^ 0x06992e25,  3)
```

Note the word **permutation** (`p1→wire0, p2→wire1, p0→wire2, p3→wire3`). Because
the routine is keyless, any client can decode the header — no key needed to read
a frame's type and length. This removes one of the two remaining client gaps;
only the key schedule (§5.1) is left.

**The header is enciphered twice.** The builder first applies this keyless
obfuscation to the header block, then the block cipher (§5.1) runs over the whole
buffer — the header block included, as its first block. So on the wire:

```
wire[0:16]   = blockcipher( headercipher( plaintext_header ) )
wire[16:...] = blockcipher( payload )         # padded to 16
```

To decode a received frame: block-decrypt every block, then undo the keyless
header obfuscation on block 0. Verified end to end — the clean-room
`impl/kdx/frame.decode_frame` recovers type, sequence, length and payload from
real wire frames byte-for-byte (`impl/tests/test_full_frame.py`). This fully
closes frame decode; the only remaining client gap is the key schedule (§5.1).

`CONFIRMED` — **the padding is not random.** If `len & 0x0f` is non-zero, the
final short block is filled by a linear congruential generator:

```
x = seed * 0x41c64e6d + 0x3039        ; 1103515245, 12345 — the ANSI C rand() LCG
fill[0..3] = x                        ; the same 32-bit word written 4 times
```

The seed is the header field at offset `0x00`. So all four padding dwords in a
final block are **identical**, and they depend on a header field rather than on
any key.

`GUESS` — how useful this is as a known-plaintext oracle. It is only an oracle if
the seed is predictable, and the seed lives in the header, which is itself inside
the first encrypted block. If field `0x00` turns out to be a counter (§3.3) the
padding is predictable and this is a real weakness; if it is random per frame it
is not. Do not build on this until §3.3's first experiment lands. What *is*
unconditional is the structural giveaway: the four identical dwords mean a
recovered final block is trivially recognisable as padding.

`CONFIRMED` — this is a **block cipher with a 128-bit block, used in ECB mode,
with a single key shared by both directions.** Evidence from
`captures/2026-08-12-server-login-admin.log`:

- In the 576-byte frames, **23 of 36 blocks are duplicates** (13 distinct), and
  the ciphertext repeats with an exact period of 8 blocks (128 bytes).
- **9 ciphertext blocks appear in both directions** — byte-identical blocks sent
  C→S and S→C.

Repeating plaintext can only survive into repeating ciphertext if encryption is
deterministic and position-independent: no chaining, no IV, no per-block
counter. And the same block appearing in both directions means both ends
encrypt with the same key. This corroborates the static reading — the cipher
takes the same context pointer for every block and does not write to it.

The security consequences are severe and worth stating plainly in the spec:
frame contents leak structure directly, and blocks can be replayed or reordered
undetectably. (The padding is only *conditionally* a known-plaintext oracle —
see the `GUESS` above; it is not listed here as an established weakness.)

### 3.3 Unresolved header fields

`CONFIRMED` — field `0x00` is a **per-frame sequence number**. Two consecutive
frames from one session decoded to `0x3202a561` then `0x3202a562`
(`captures/session-hc.log`). It increments by one per frame and also seeds the
LCG padding (§3.2). Its base value is per-connection (a large non-zero start).

`SUPERSEDED in part` — that is true of **pushes** and false of **replies**: a
reply repeats the request's `field0` unchanged and does not advance the sender's
sequence (§8.1, and §7.5 where eight account opcodes were measured with their
headers kept). The two consecutive frames above must both have been pushes. The
sequence is per-connection and advances **once per push**.

`CONFIRMED` (negative) — field `0x08` is **not a fragment index**. It was read
as one from the binary: a big-endian `u16` holding an outer-loop counter
initialised to 1, with the first frame's wire bytes `00 01 00 00`. The
experiment this section asked for — *"send a payload large enough to drive the
outer loop more than once and check that `0x08` increments"* — has now been run
against a stock 1.620 server (`captures/rust-frag/EVIDENCE.txt`,
`rust/kdx-net/examples/counter_probe.rs`).

Eight requests on one connection, whose replies span five orders of magnitude:

| reply | payload | `+0x08` | `+0x0a` |
|---|---|---|---|
| 101 User List (push) | 564 | **0** | 0 |
| 105 Server Info (push) | 133 | **0** | 0 |
| 109 Pong | 0 | **1** | 0 |
| 116 Your Address | 16 | **1** | 0 |
| 114 Extra Server Info | 122 | **1** | 0 |
| 215 Chat List | 180 | **1** | 0 |
| 401 File List (root) | 208 | **1** | 0 |
| 171 Server Settings | 264 | **1** | 0 |
| **401 File List (200,000 items)** | **22,080,004** | **1** | 0 |
| 109 Pong (again) | 0 | **1** | 0 |

A twenty-two-megabyte reply arrives as **one frame** with the field still at 1.
An index that does not move across a hundred-thousand-fold change in payload
size is not counting frames. What the field tracks is **reply versus push**,
which is what §8.1 already uses it for and what §7.5's pushes had already hinted
at — a loop counter initialised to 1 does not produce the 0 they all carry.

`+0x0a` is **zero in every frame measured**, including that one. Both codecs now
read and write it rather than dropping it (`kdx_proto::frame::Header::word_0a`):
it was previously neither parsed nor emitted, so a peer that set it would have
been invisible, and the question could not have been answered from data.

`CONFIRMED` — the builder contains an **outer loop**. What it is not is a
fragmenter: nothing in either direction has ever produced two frames for one
logical message, and the two places where it would have to are both measured
negatives — a 22 MB control reply here, and §7.4's file at 4 GiB, where the
vendor truncates the length field into its `u32be` and streams the file anyway
rather than splitting it. Whatever the loop iterates over, it is not fragments
of a message.

## 4. Handshake and authentication

Not yet recovered. See `SKPK` (§1.1) for the primary lead.

`CONFIRMED` — **the client speaks first.** A bare TCP connection to the server
was accepted and held open, and the server sent **zero bytes**, both immediately
on connect and after 16 bytes of zeros were sent to it. It did not disconnect.
Reproduced via `docker/capture-handshake.sh`; artifact
`captures/handshake.log`. So there is no server banner or server-initiated
key exchange — the opening move is the client's.

### 4.1 Session shape

`CONFIRMED` — a real login (`admin`/`adminpass` from `KDXClient.lexe` to
`KDXServer.lexe`, both under the `kdxtap` shim) produces this exchange.
Artifacts: `captures/2026-08-12-server-login-admin.log` and the matching
client-side log.

| Dir | Bytes | 16-aligned |
|---|---|---|
| C→S | 44 | no |
| S→C | 36 | no |
| C→S | 44 | no |
| S→C | 44 | no |
| C→S | 576 | yes |
| S→C | 576 | yes |
| S→C | 112 | yes |

`CONFIRMED` — there are **two distinct phases**, and they use **two different
transmit paths**. The first four messages are not multiples of the 16-byte cipher
block; every message after them is.

This is no longer an inference from the sizes. In a single instrumented run the
server transmitted four times (36, 44, 576, 112 bytes) while the frame builder
`0x080863b4` was called **exactly twice** — for the 576 and the 112. The 36- and
44-byte handshake messages therefore never pass through the builder at all.

`CONFIRMED` — that second transmit path is now located. Hooking all three send
wrappers shows the handshake is emitted by the **connection engine**, not the
frame builder:

| Message | Bytes | Emitted by | Via wrapper |
|---|---|---|---|
| handshake 1 | 36 | `0x080872f4` | `0x08098104`, called directly |
| handshake 2 | 44 | `0x0808751c` | `0x08098270` |
| User List | 576 | frame builder `0x080863b4` | `0x08098104` |
| Server Info | 112 | frame builder `0x080863b4` | `0x08098104` |

The inbound half is `0x08087024`, sole caller of the `recv` wrapper. These
connection-engine functions are what to read to recover the handshake message
layouts; §3's framing applies only from the fifth message onward. Detail in
`analysis/findings/handshake-path-and-accountdb.md`.

`LIKELY` — the four opening messages are a **challenge-response**, not a key
exchange (§4.2, §4.3): both ends already hold the key as `SHA1(password)`, so
nothing secret needs transmitting. The 44-byte size matches the authentication
token's 44-byte hash input (§4.3) — the token is the obvious payload of one of
these messages. All four are high-entropy with no visible structure, consistent
with hashed/encrypted token material rather than a key on the wire.

### 4.1a Handshake message contents

`CONFIRMED` — **the opener length and version track the login-name length.** The login name sits at offset 36 as `name + NUL`, padded to a 4-byte boundary; the message is `36 + field` bytes and the version's low nibble is `2·(field/4)+1`. A 1–4-char name → 4-byte field → **40-byte opener, version 0x01100003**; a 5–8-char name → 8-byte field → **44-byte opener, version 0x01100005**. The server derives the name length from the message length, so a short name padded to a fixed 8 bytes fails to match its account (it falls back to another account and rejects the token). Implemented in `kdx.handshake.build_opener`.


`CONFIRMED` — **the word at opener +0x14 (`field20`) is the caller's own story
challenge: the position at which it demands the accept prove it holds the story
blob.** The handshake challenges *both* ways. The server names a position in its
challenge (§4.2) and the client answers it in the token; the client names one
here, in the very first message, and the server must answer it in the accept.
The two are independent and normally differ.

That is why the field looked like noise: ninety openers from real-client
captures carry ninety different values scattered over `0x000`–`0x6a0`, with no
relation to the login, the connection type or the message length — the same
range, and for the same reason, as the accept slice positions. Over 98 captured
logins the accept's 20 bytes equal `story[field20 : field20+20]` in **95**; the
handful of misses are capture logs that interleave a second connection on one
descriptor, so the frame pairing picks up the wrong accept.

A server that ignores this and picks its own position is **refused by the
original client** — see §10, where it cost a long hunt. Earlier revisions of this
document said "the server does not read it", generalising from transfer openers,
where it genuinely is ignored (§7.4: replays with `0x332`, `0x31b` and `0x000`
are all accepted, because a transfer connection's accept carries no proof).
Implementations must read it on a **login** connection. Sending a constant is
fine on the calling side — ours sends `0x205` — since the position is the
caller's free choice.

`CONFIRMED` — the two server→client handshake messages were captured
pre-encryption (`tools/frida/hs-plaintext.gdb`, `captures/hsplain-p*.log`):

- **36-byte message (challenge).** Nine 32-bit words of PRNG output, copied from
  `conn+0x68` and sent by `0x080872f4` via send_A with **no cipher call** — i.e.
  raw on the wire. The emitter first calls `0x0807aac0` (a rotate-heavy routine,
  the nonce generator). This must be unencrypted: the server sends it before it
  knows which account is connecting, so it cannot yet hold a key. High entropy
  because it is random, not because it is encrypted.
- **44-byte message (token).** Built by `0x0808751c` from the interleave of the
  eight master-key words with three of the challenge nonce words, at buffer
  offsets 4/16/28 — the §4.3 construction — and SHA-1'd at `0x0807bbfc`. Sent via
  send_B, ending in `0x88` like the wire capture.

`CONFIRMED` — **the three "session words" are not three random words.** Across
98 captured handshakes (`captures/*-cli.log`), read as wire bytes:

* **word 0 always ends with the bytes `03 a2`** — in openers *and* challenges,
  from clients, servers, transfer links and voice links alike. It is a protocol
  tag, not entropy. (95 of the 98; the exceptions are the no-login openers.)
* **word 1 tracks the peer's word 1**, read big-endian: a client sending
  `52 7f 93 24` gets `52 7f 90 f2` back, `53 d1 1f 0d` gets `53 d1 1d ef`. The
  top two bytes always agree and the difference is a few hundred, so both ends
  are sampling one shared clock a moment apart. The unit is not settled — the
  values do not line up with seconds or milliseconds from any epoch tried, and
  they move far more between captures days apart than a wall clock would.
* **word 2 is unrelated between the two ends**, so it carries no constraint.

This matters for anything answering a handshake rather than starting one, and
it is invisible from the initiator's side, which is why the client library
never needed it.

`CONFIRMED` — the nonces are **per-connection**: two logins hashed different nonce
triples (`b7ec03a2/48f65821/68966df5` vs `6e8a03a2/48f65978/4c4501ca`). This is a
genuine challenge-response and is why same-password sessions differ on the wire.

`CONFIRMED` — the token construction, read from `0x0808751c` between the hash and
the send:

```
buf44 = interleave(master_key[0..7], nonce[0..2])   ; the SHA-1 input
digest = SHA1(buf44)                                 ; 0x0807bbfc, 20 bytes
token  = E_k(digest)                                 ; 0x0806565c, the session
                                                      ; cipher, one 16-byte block
```

So the token is **`E_k(SHA1(master_key ⋈ nonces))`** — the digest encrypted with
the *same* block cipher used for frames. This resolves every earlier puzzle: the
raw digest does not appear on the wire because it is encrypted; the message is
not 16-aligned because the 20-byte-ish token is carried inside handshake framing,
not block-encrypted as a whole.

`CONFIRMED` — handshake **header obfuscation.** The framing word is
`bswap32( conn[0x78] XOR 0x201f7790 )`. The magic `0x201f7790` appears exactly
once in each of all four binaries (both Linux, both Windows), and the client uses
it in the same place — it is a fixed, shared framing constant, not a key. This is
why the handshake messages look high-entropy despite the challenge itself being
raw nonces: the header word is scrambled by a constant XOR, and the token body is
cipher output. `conn[0x78]` is `LIKELY` a per-message counter (it is read here and
updated nearby).

The security reading is unchanged and worth restating: the header "encryption" is
a fixed XOR anyone can undo, and the token proves knowledge of a key that is
unsalted `SHA1(password)` (§4.4). Neither adds real protection.

#### Handshake message framing

`CONFIRMED` — handshake messages are 44 bytes with a **subtype byte at offset
40**; `0x10` marks the authentication token. The client and server share this
code: the client's framer is `0x080ec280` and the server's `0x0808751c`, and they
are instruction-for-instruction the same shape (same `push 0x2c`, same
`cmp <sub>, 0x10`, same magic constant).

`CONFIRMED` — the framing is a **keyless obfuscation**, read from
`0x080ec2a8`–`0x080ec347`:

```
buf[0]  = bswap32( seq XOR 0x201f7790 )        # seq = connection counter
x = bswap32( buf[0] )
for i in 0..9:                                  # dwords 1..10, i.e. bytes 4..43
    x = (2*x + 0x4878) mod 2^32
    buf[1+i] ^= bswap32(x)
```

So the whole message after the first dword is XORed with a linear-congruential
keystream seeded from the first dword. No key is involved — this is obfuscation,
not encryption, and any client can reproduce it.

Note the keystream **converges**: because the recurrence multiplies by 2, the
seed is shifted out after 32 iterations and later words tend to a fixed pattern
(observed high byte `0x88`). That, not a trailer, is the likely explanation of
the `0x88` seen at the end of handshake messages.

`CONFIRMED` — the **client builds its token exactly as the server does** (§4.3):
it interleaves the eight master-key words with three per-connection session words
(at `conn+0x74` in the client's object layout, `conn+0x68` in the server's),
SHA-1s the 44-byte result, and encrypts the digest with the session cipher. Read
from `0x080ec357` onward. Captured pre-framing, a client token message is:

```
[0:16]  = E_k(SHA1(master_key ⋈ session_words))
[16:20] = ??            (e.g. 48a3840f)
[20:40] = zero
[40]    = 0x10          (subtype: token)
[41:44] = zero
```

`CONFIRMED` — the client's **opening** 44-byte message, recovered by
deobfuscating captured traffic (the framing is keyless, §4.1a). Layout:

```
[0:4]   seq word (framing)
[4:8]   "%TXP"
[8:12]  "%KDX"
[12:16] client version (0x01100005 observed)
[16:20] 0
[20:24] 0x000002LL   where LL = login length
[24:36] three client session words (nonces)
[36:44] login name, NUL-padded to 8 bytes
```

`CONFIRMED` — the full exchange, with directions and the crypto verified against
the real server:

| # | Dir | Bytes | Contents |
|---|---|---|---|
| 0 | S→C | 8 | fixed greeting `01000b0000005309` |
| 1 | C→S | 44 | opener (above) with client nonces |
| 2 | S→C | 36 | challenge: `%TXP %KDX version 0 words[3]` (server nonces) |
| 3 | C→S | 44 | token |
| 4 | S→C | 44 | server token |

`CONFIRMED` — the **token** message: `E_k(SHA1(master_key ⋈ nonces)[0:16])` at
[0:16], then the digest's last 4 bytes at [16:20], then a 20-byte story slice
(below) at [20:40], then subtype `0x10` at [40]. Each side signs the *other*
side's nonces — the client token uses the **server's challenge** nonces, the
server token uses the client's opener nonces. The nonce words are carried
verbatim (no byte-order conversion). All of this reproduces real client tokens
exactly (`impl/kdx/handshake.py`, verified against `captures/clienttok-*.log`).

`CONFIRMED` — a **story-text integrity check** gates login, *and it is fully
recovered*. Before verifying the token crypto, the server compares 20 bytes of
the received token against a slice of the embedded "Sale of the Cesspool" story
blob (`0x080ab5a0`, identical in the client, 1739 bytes). The slice **position is
chosen by the server** as `random mod (len − 19)` when it emits the challenge
(`0x080872f4`), stored at `conn+0x9c`, **and transmitted to the client in the
challenge at byte offset 22 as a big-endian u16**. The client reads it and places
`story[pos:pos+20]` in its token at bytes [20:40]. Verified end to end — with the
correct slice the server's story comparison matches and login proceeds.

The modulus is worth spelling out because it is easy to write down wrong. A
20-byte slice at position `p` needs `p + 20` bytes to exist, so the last legal
position is `len − 20` = 1719 and there are **1720** of them — which is what
`len − 19` means. Our own Python said `len − 20` in five places, giving 1719
positions and never demanding the last one. That is harmless in a client (a
position it never asks for is one it never has to prove) but wrong in a
responder, which would refuse a legitimate challenge from a client that does
follow the spec. Fixed in `impl/kdx/handshake.py:story_positions()`, which the
five sites now share; the Rust port carries it as `STORY_POS_MAX`, the largest
legal position **inclusive**.

`CONFIRMED` — **token framing differs from other handshake messages.** Ordinary
handshake messages replace dword 0 with the obfuscated sequence word; a *token*
message keeps its own dword 0 (the first word of `E_k`), and the LCG keystream is
seeded from it either way. With this, the server's 20-byte crypto comparison
matches and it replies with subtype `0x10` (accept). The clean-room client
(`impl/kdx/client.py`) performs the whole handshake and **logs in to the real
server**, then lists files and chats.

(The trailing `0x88` noted on handshake messages is explained above as keystream
convergence, not a trailer.)

`CONFIRMED` — **a name whose length is an exact multiple of 4 carries no
terminator.** The field holds the name padded to a 4-byte boundary, so the rule
is `field = max(4, round4(len(name)))`, *not* `round4(len(name) + 1)`. Reserving
a NUL for a 4-, 8- or 12-character name pushes it into the next field size and
the server rejects the login (subtype 0x01). Verified live by fixing the field
size and version independently of the name:

| Login | field 4 | field 8 | field 12 |
|---|---|---|---|
| `abc` (3) | **accepted** | rejected | rejected |
| `abcd` (4) | **accepted** | rejected | rejected |
| `abcde` (5) | rejected | **accepted** | rejected |
| `abcdefgh` (8) | rejected | **accepted** | rejected |

So `"abcd"` occupies a 40-byte opener at version `0x01100003` with no NUL, and
`"abcdefgh"` a 44-byte one at `0x01100005`. Before this correction, logins of
length 4, 8 or 12 could never connect.

`CONFIRMED` — **the version's low byte is a bit per size step, not a counter**:
`1 | (1 << field/4)`, giving `0x03` for field 4, `0x05` for field 8 and `0x09`
for field 12. The earlier reading `2 * (field/4) + 1` agrees at fields 4 and 8
and diverges from field 12 on, where it predicts `0x07`; a 9-character login is
accepted at `0x09` and rejected at `0x07`.

`CONFIRMED` — **logins shorter than 3 characters cannot authenticate.** A 1- or
2-character account is created and listed correctly but every login attempt is
rejected, at any field size; 3 through 8 all connect. So the usable login length
is **3 to 8 characters**, which is what `impl/` enforces.

`CONFIRMED` — **login names of 3 to 31 characters authenticate; 32 and longer
are refused.** Swept end to end against a real 1.620 server: an account was
created at each length and then logged into with it (`probes/loginsweep.py`).
Every length from 3 to 31 succeeded. 32, 33, 40 and 48 were created but refused
the handshake with subtype `0x01`, and 64 could not be created at all — the
ceiling is what a 32-byte field with a NUL terminator gives.

This **withdraws** the previous entry here, which reported that 9 and 17
characters worked while 13 "was rejected at every field size and low byte
tried". 13 works. That sweep predates the correction that the opener version's
low byte is simply the name length (§4.1a) and its field is `round4(len)`; with
the wrong formula the search ranged over combinations that could not succeed,
and one length happening to fail looked like a property of the protocol rather
than of the prober.

### 4.2 The session key varies only with the password

`CONFIRMED` — **the cipher key is a deterministic function of the account
password** (and §4.4 identifies it as unsalted `SHA1(password)`). It is not
hard-coded per build, and it is not session-random.

Established by dumping the cipher context directly from
`connection + 0x4d4` (4352 bytes, `tools/frida/keydump.gdb`) across four runs,
each a fresh container with a freshly-initialised server, and byte-comparing:

| Run | Login | Password | Client name | Key vs. baseline |
|---|---|---|---|---|
| A | `admin` | `adminpass` | `TESTUSER` | baseline |
| B | `zoltan` | `Xq7vertigo2026` | `WHOLLYDIFFERENT` | **differs** (4236/4352) |
| C | `admin` | `adminpass` | `WHOLLYDIFFERENT` | **identical** (0/4352) |
| D | `admin` | `totallyother` | `TESTUSER` | **differs** (4243/4352) |
| E | `zoltan` | `adminpass` | `TESTUSER` | **identical** (0/4352) |
| G | *(guest — no login or password)* | | `GUESTUSER` | **differs** (4244/4352) |

Runs C and E each change exactly one thing — the client's display name, and the
account's **login name** — and both reproduce the key byte-for-byte, including
all 160 bytes of round keys. Run D changes only the password and produces a
completely different key.

So of the inputs tested, **only the password matters.** The login name is not an
input, which is worth noting explicitly: the key is not bound to the identity it
authenticates.

The ciphertext agrees: across sessions sharing a password, 18 encrypted blocks
are byte-identical; across sessions with different passwords, **zero** blocks
are shared.

#### Correction to an earlier claim in this document

A previous revision of §4.2 stated that "the encryption key does not vary
between sessions" and that "a single recovered key decrypts every KDX session".
**That was wrong.** It generalised from two runs that happened to share every
input, including the password. The block-level constancy was real; the
explanation was not. Dumping the key directly — rather than inferring constancy
from ciphertext — is what caught it, and is the reason that method is now
preferred here over inference from block repetition.

#### What follows

- **No forward secrecy, and no per-session randomness.** Every session under a
  given password uses the same key, so one recovered key decrypts every past and
  future session for that account. The four handshake messages differ between
  sessions but evidently do not feed the key.
- **The key is password-equivalent.** Recovering it is as damaging as recovering
  the password, and it is reusable indefinitely.
- **Captured traffic is offline-attackable.** An attacker can guess a password,
  run the key derivation, decrypt one block and check it against the known frame
  structure of §3.1 — a self-verifying oracle needing no interaction with the
  server. Password strength is the *only* thing protecting a recorded session.
- SHA-1's role is now identified, and it is **not** key derivation — see §4.3.
  It builds the authentication token. (An earlier revision guessed derivation
  here; reading `fcn.0808584c` settled it.)
- `LIKELY` — the four handshake messages are a challenge-response proving
  knowledge of the key, not a key exchange. Nothing needs transmitting when both
  ends already hold the key. Two sessions with the same password produce
  different handshake bytes, which rules out the messages being the key itself,
  and §4.3 identifies a token construction bound to per-session words that fits
  exactly.

**Guest connections** are covered in §4.4: they use a single universal constant
key (`SHA1("")` baked into every binary), confirmed identical across servers.

### 4.3 Where the key actually comes from

`CONFIRMED` — **the master key is stored on the server, not derived at login.**
Read from `fcn.0808584c`, the sole caller of the key schedule; full detail in
`analysis/findings/key-derivation.md`.

```
fcn_0808584c(conn, key32):
    if (conn[0x90] == 0) return 0          ; gate
    memcpy(conn + 0x4b4, key32, 0x20)      ; 32-byte master key, verbatim
    key_schedule(conn + 0x4d4, key32)      ; expand into the cipher context
```

and its caller supplies `key32` as `account_record + 0x74`, after a
case-insensitive comparison of the login name held at `account + 0x58` as
`[len:u8][chars]`.

| Offset | Size | Contents |
|---|---|---|
| `conn+0x4b4` | 32 | master key, copied verbatim from the account record |
| `conn+0x4d4` | ~4352 | expanded key / cipher context |

So the key is a **32-byte secret stored per-account in `Accounts.dat`**. Changing
the password rewrites it, which is why §4.2's run D changed the key; the login
name is merely the lookup handle, which is why run E did not.

§4.4 identifies `account+0x74` concretely: it is `SHA1(password)`, unsalted. The
account record therefore stores the password's SHA-1 directly, and that value is
the session key.

`CONFIRMED` — **the authentication token.** After scheduling the key, the same
function builds a 44-byte buffer interleaving the eight key words with three
session words from `conn+0x68`, hashes it, and encrypts the digest in place:

```
token = E_k( SHA1( key_words ⋈ session_words ) )     ; 44 bytes in, 16 out
```

This is the first identified use of SHA-1 in the protocol, and it is
**authentication, not key derivation** — which revises the `LIKELY` in §4.2. It
also explains why two sessions sharing a password still produce different
handshake bytes: the session words vary, so the token varies while the key does
not.

`GUESS` — `conn+0x68..0x73` holds nonces carried in the 44/36/44/44 opening
messages. The 44-byte hash input is a suggestive match for the 44-byte wire
messages, but the two have not been shown to be the same buffer.

#### Consequences

- **`Accounts.dat` contains live decryption keys.** Read access to that file
  yields, for every account, the key that decrypts all of that account's traffic
  including previously recorded sessions — with no cracking step. That is
  materially worse than a salted password hash, and worth stating in any
  deployment guidance.
- Because the token proves knowledge of the key, the same file is sufficient to
  authenticate as any user.

### 4.4 The account key is `SHA1(password)`, unsalted; the guest key is a universal constant

`CONFIRMED` — **an account's 32-byte master key begins with the unsalted SHA-1 of
its password.** Dumped from `conn+0x4b4` for `admin`/`adminpass`:

```
adminpass : 74913f5c d5f61ec0 bcfdb775 414c2fb3 d161b620 | 74913f5c d5f61ec0 | 22feae01
secondpass: 5d3f4b62 ebca5f48 d5cfb26a 3b1eed5e 2e0c1f77 | 5d3f4b62 ebca5f48 | 6796f04a
            └────────────── SHA1(password) ───────────┘   └ SHA1[0:8] repeat ┘ └ tail ┘
```

Confirmed over **two** passwords: the first 20 bytes are `SHA1(password)`
exactly and contiguously — no salt, no login name, no server value — and bytes
20..27 repeat `SHA1(password)[0:8]`.

`CONFIRMED` — the 4-byte **tail is deterministic from the password**, not random
per account: runs A and C of §4.2 used the same password on *separately
initialised* servers and produced byte-identical expanded contexts. It is also
genuinely load-bearing — zeroing it changes 4255 of 4256 context bytes.

`CONFIRMED` — **the complete derivation**, read from `0x080669cc` and verified
against all three captured master keys (two passwords plus guest):

```
master_key(password):
    if password is empty:                 # guest — a hard-coded literal
        return da39a3ee caaebe6e 5e6b4b0d ba8e29ba
               3255bfef 18a2b5c4 95601890 afd80709
    d = SHA1(password)                    # 20 bytes
    out[0:20]  = d
    out[20:24] = d[0:4]                   # repeat digest word 0
    out[24:28] = d[4:8]                   # repeat digest word 1
    out[28:32] = big-endian( FNV1(password) )
```

where `FNV1` is the 32-bit **FNV-1** hash (multiply *then* XOR) with an initial
value of **1** rather than the usual offset basis:

```
h = 1
for each byte b of password:
    h = (h * 0x01000193) mod 2^32
    h = h XOR b
```

The result is byte-swapped before storing, so the four tail bytes are the FNV-1
value in big-endian order. The guest branch returns the constants above verbatim
— which is why the guest key is universal (§4.4) and why it contains `SHA1("")`
in the digest positions.

Everything about the key is therefore computable from the password with no
capture and no server contact.

The digest does not appear in `Accounts.dat` in the clear because the account
database is itself encrypted (§4.3).

`LIKELY` — those trailing 12 bytes are a fixed padding rule to stretch a 20-byte
digest to the 32-byte key width, not additional entropy. Only 4 of the 32 bytes
are unaccounted for and they may be constant. *Experiment:* dump a second
account's master key and see whether the tail follows the same rule.

#### The guest key is a universal constant

`CONFIRMED` — a guest connection (empty password) uses a key that is **identical
across independently-initialised servers**: runs G and H, on two separate
servers, produced byte-identical expanded keys (0 of 4352 differ). The guest
master key is a **literal hard-coded in all four binaries** — it appears as inline
`mov` immediates at `0x080669eb` in the server (and corresponding sites in the
client and both PEs):

```
da39a3ee caaebe6e 5e6b4b0d ba8e29ba 3255bfef 18a2b5c4 95601890 afd80709
```

The five words `da39a3ee 5e6b4b0d 3255bfef 95601890 afd80709` are `SHA1("")`,
the SHA-1 of the empty string — so the guest key is precisely "the empty-password
case" precomputed and baked in. (Its byte layout differs from the runtime
`admin` key above, because it is a stored literal rather than freshly
constructed; the two are not required to match byte-for-byte and do not.)

Therefore **every KDX server's guest traffic, on any host and in any era, is
encrypted under the same key** — one that is computable from published constants
with no capture and no server access.

#### Consequences

- **Guest sessions have no confidentiality at all.** The key is a global
  constant. Any guest session, anywhere, live or recorded, decrypts with a key
  an attacker already has.
- **For password accounts there is no salt.** The key is `SHA1(password)`, the
  same for a given password on every server. A single precomputed
  password→SHA-1 table (which already exists publicly for common passwords)
  serves every KDX deployment ever made. The offline attack of §4.2 reduces to
  one SHA-1 per guess with no per-target work.
- Combined with §4.3 (the server stores this value and it is the key), the whole
  scheme offers confidentiality only as strong as an unsalted SHA-1 of the
  password — which for weak passwords is effectively none.

`GUESS` — the exact 32-byte construction (the tail rule, and whether the empty
literal is genuinely the same function's output on `""`). Not load-bearing for
the headline finding, which rests only on the contiguous 20-byte match.

## 5. Cryptographic primitives

Located statically. Full detail and method in
`analysis/findings/crypto-primitives.md`. **None of this is yet connected to the
connection path** — the socket wrappers are called indirectly through C++
vtables, so static call-graph climbing could not link cipher to socket. What
follows is "these primitives are in the binary", not "these primitives encrypt
the wire".

`CONFIRMED` — **SHA-1** is present and is stock. Fully unrolled 80-round
compression function at `0x0807bff0`; init at `0x0807bc19`. The four round
constants each appear exactly 20 times. Distinguished from MD5 by the presence
of `0xc3d2e1f0`. Also present in the client.

`CONFIRMED` — **CRC-32** at `0x0806fa28`, table at `0x080b2de0`, standard
non-reflected polynomial `0x04c11db7`.

`CONFIRMED` — **Two 256-byte S-boxes** at `0x080afac0` and `0x080afbc0`, each an
exact bijective permutation of 0..255, each referenced 246 times by the single
function `0x08062840` (the most xor-dense in the binary: `xor=888`, `rol=40`).
They are *not* inverses of one another and neither is involutive, so they are
two substitution layers in one round function rather than an encrypt/decrypt
pair. Both tables also appear in the client, at the same `0x100` spacing.

`CONFIRMED` — the cipher is **not** AES, Blowfish, TEA, RC5/RC6 or SHA-256 by
constant and S-box signature; all were tested and are absent.

### 5.1 The block cipher — CONFIRMED

`CONFIRMED` — the bulk cipher is a **custom 128-bit block cipher**, recovered in
full from `0x0806565c` (encrypt) and **validated**: a Python reference built from
the disassembly reproduces a captured `(expanded-key, plaintext, ciphertext)`
triple exactly, inverts it, and — encrypting known plaintext payload blocks with
the derived key — reproduces blocks seen **on the wire**. Reference and validation
in `analysis/cipher_reference.py`.

**Block:** four 32-bit words `A,B,C,D`, each little-endian from consecutive
4-byte groups of the 16-byte block.

**Expanded-key context** (the ~4 KB at connection `+0x4d4`, produced by the key
schedule `0x08062840` from the 32-byte master key of §4.4):

| Region | Contents |
|---|---|
| `+0x000, +0x400, +0x800, +0xc00` | four key-dependent S-boxes `S0..S3`, 256 × u32 each |
| `+0x1000 … +0x100c` | input whitening `K0..K3` |
| `+0x1010 … +0x101c` | output whitening `K4..K7` |
| `+0x1020 … +0x109c` | 32 round subkeys (`K8..K39`), two per half-round |

**Round function:**

```
F(x, r) = S[r][x0] ^ S[r+1][x1] ^ S[r+2][x2] ^ S[r+3][x3]      (indices mod 4)
```

where `x0..x3` are the bytes of `x` LSB-first. The rotation `r` is **0** when the
source word is `A` or `C`, and **1** when it is `B` or `D`.

**Encryption:**

```
A^=K0; B^=K1; C^=K2; D^=K3                          # input whitening
for half in 0..15:                                  # 16 half-rounds
    (Ka,Kb) = (K[8+2*half], K[9+2*half])
    if half even:                                   # update C,D from A,B
        s = F(A,0) + F(B,1)                          # 32-bit add, mod 2^32
        C = rol(C ^ (s+Ka), 31)
        D = rol(D,1) ^ (F(B,1) + s + Kb)
    else:                                            # update A,B from C,D
        s = F(C,0) + F(D,1)
        A = rol(A ^ (s+Ka), 31)
        B = rol(B,1) ^ (F(D,1) + s + Kb)
C^=K4; D^=K5; A^=K6; B^=K7                           # output whitening
output = LE(C) ++ LE(D) ++ LE(A) ++ LE(B)           # note the C,D,A,B word order
```

All additions are mod 2³². `rol` is 32-bit left-rotate. Decryption reverses the
half-rounds (`ror`, subtracting the subkeys in the mix) — see the reference.

This is a **Feistel-like construction over four words** with key-dependent S-boxes
— Blowfish-shaped (four 32-bit S-boxes, ~4 KB expanded key) but with a 128-bit
block and a different, XOR-combined F-function. It is Hinkley's own design, as the
brief said; the earlier "matches nothing standard" is now "recovered and
specified", and the round function is no longer a black box.

### 5.3 Key schedule — structure mapped, reconstruction pending

`CONFIRMED` — the schedule `0x08062840` expands the 32-byte master key (§4.4)
into the §5.1 context, and is **recovered and validated byte-exact**: an
executable model reproduces the full used region (4096 bytes of S-boxes + all
160 bytes of round keys) for **two independent captured master keys** — the
`admin` account key and the guest key. Model and validation:
`analysis/emulate_keysched.py`; structure and extracted tables in
`analysis/findings/key-schedule.md`.

**Constant tables** (extracted to `analysis/keysched-tables/`):

| Name | vaddr | size | role |
|---|---|---|---|
| `sbox1` | `0x080afac0` | 256 | byte permutation |
| `sbox2` | `0x080afbc0` | 256 | byte permutation |
| `source` | `0x080afcc0` | 4096 | 1024 u32 values; the pool the output S-boxes are drawn from |
| `mix` | `0x080b0cbf` | 608 | key-state mixing table (index table + 22 overlapping columns) |
| `data` | `0x080db3c0` | 512 | fill-chain seed table |

**Phase 1 — key state.** A 16-byte state (all zero initially) is derived from the
32 master-key bytes. For each key byte `k` at index `i`, *if `k` is non-zero*
(a zero byte is skipped entirely), an index `idx = mix[k]` is formed and four
state bytes are XORed with four column entries `mix[c_j + idx]`. The four target
state bytes advance in groups as `i` advances, and the column offsets `c_j`
follow a fixed cycling sequence of 22 values.

**Phase 2 — S-box fill.** `CONFIRMED` exactly. With state bytes `s[0..15]`, and
loop counter `n = 0..255` using two data-table indices `p = 2n` and `q = 2n+1`:

```
S0[n] = source[  chain(s0,  data[q], sbox2, s4, sbox1, s8,  sbox1, s12) ]
S1[n] = source[  chain(s1,  data[p], sbox2, s5, sbox2, s9,  sbox1, s13) + 256 ]
S2[n] = source[  chain(s2,  data[p], sbox1, s6, sbox1, s10, sbox2, s14) + 512 ]
S3[n] = source[  chain(s3,  data[q], sbox1, s7, sbox2, s11, sbox2, s15) + 768 ]

where chain(a, d, B1, b, B2, c, B3, e):
    t = a ^ d ;  t = b ^ B1[t] ;  t = c ^ B2[t] ;  t = e ^ B3[t] ;  return t
```

So each output S-box is a **state-selected permutation of a quarter of the
`source` pool**.

**Phase 3 — round keys.** The 40 subkeys (`ctx+0x1000 … +0x109c`) are computed
directly from master-key bytes: per subkey, two 4-stage chains over key bytes
(each stage XORing a key byte and passing through `sbox1`/`sbox2`, with a
per-subkey XOR constant) produce two indices, and the subkey is
`source[i1] ^ source[i2 + 256]`.

`CONFIRMED` — **phases 1 and 2 are now implemented natively and validated
byte-exact**: `impl/kdx/keysched.py` reproduces the whole 4096-byte S-box region
of the context for five different master keys, with no vendor binary involved.
The per-key-byte mixing table is `impl/kdx/tables/phase1.json`, and the state's
stack layout is the one quirk worth recording: **the 16 state bytes live at raw
frame offsets 17–31 and 33 — offset 32 is skipped.**

**Table extraction gotcha.** The `data` seed table is in `.data`, whose
vaddr→file mapping differs from `.rodata` by 0x1000 in this binary
(`.rodata` 0x080ab580→0x63580, `.data` 0x080db380→0x92380). Extracting it with
the `.rodata` offset silently yields 512 zero bytes, which makes the phase-2
chain look wrong when it is in fact exactly as documented above. The correct file
offset for `0x080db3c0` is `0x923c0`.

`CONFIRMED` — **phase 3 (the 40 round keys at ctx+0x1000) is fully
reconstructed.** The earlier "two 4-stage chains per subkey" reading was wrong;
the real shape is:

The 40 words are produced in **20 blocks of two**. Each block runs **eight
chains**. Chain `j` (`j = 0..7`) reads master-key bytes
`(0x18+j, 0x10+j, 0x08+j, j)`, XORs the chain's constant into the first, and
passes through three byte S-boxes:

```
t = key[0x18+j] ^ const
t = B1[t] ^ key[0x10+j]
t = B2[t] ^ key[0x08+j]
t = B3[t] ^ key[j]
value = source[ (j mod 4)*256 + t ]
```

with `(B1,B2,B3)` selected by `j mod 4` as
`(S2,S1,S1) (S2,S2,S1) (S1,S1,S2) (S1,S2,S2)`.

Chains 0–3 XOR together into `a`, chains 4–7 into `b`, and the pair is then
mixed and stored:

```
b = rol(b, 8)
a = (a + b) mod 2^32
b = (b + a) mod 2^32
b = rol(b, 9)
ctx[0x1000 + 8*blk] = a ;  ctx[0x1004 + 8*blk] = b
```

The **160 chain constants** (8 per block, in order) are in
`impl/kdx/tables/phase3_consts.json`. Note when transcribing them from the
disassembly: a chain whose constant is **zero** is compiled *without* the
`xor eax, imm`, so a parser keyed on that instruction silently drops it — which
is what produced the earlier over/under-counted tables.

`CONFIRMED` — **the key schedule is now implemented natively end to end.**
`impl/kdx/keysched.py` reproduces the **entire 0x1100-byte context, byte for
byte**, against the executable model for 14 master keys including random ones,
an all-zero key and an all-0xFF key. `impl/` no longer references any vendor
binary: a tree containing only `impl/` logs in to a live server, lists files and
lists accounts (`docker/standalone.sh`).

### 5.2 Standard primitives

`CONFIRMED` — SHA-1 and CRC-32 are stock (§5 header above). The brief's claim that
the crypto is wholly non-stdlib is wrong: only the block cipher and the key
schedule are custom.

Still unknown: the key exchange, where SHA-1 is used (password hashing, key
derivation, or frame integrity), and the cipher's round structure.

## 6. Message payloads

`CONFIRMED` — plaintext was obtained by breaking on the frame builder
`0x080863b4` before it encrypts (`tools/frida/plaintext.gdb`, driven by
`docker/capture-plaintext.sh`). Artifact: `captures/plaintext.log`.

This **validates the whole chain independently**: the opcode catalog of §1 was
read from a jump table, the builder signature of §3 from push-order analysis, and
both predicted exactly what the plaintext turned out to contain.

### 6.1 Type 101 — User List

A bare concatenation of user records — no outer count, no separator — walked by
each record's own length. Also the payload of 103 User Joined (one record).

| Offset | Type | Field |
|---|---|---|
| `+0x00` | `u32be` | **user id** (assigned from 1 per connection) |
| `+0x04` | `u32be` | `??` |
| `+0x08` | `u32be` | **DCC listen port** (10600 by default, §8) |
| `+0x0c` | `u16be` | **icon block length**, 0 when the user has no icon |
| `+0x0e` | `u8[3]` | **foreground colour** — the user's own name colour, RGB |
| `+0x11` | `u8[3]` | **background colour** — RGB |
| `+0x18` | `u16be` | **name length** |
| `+0x1a` | `u8` | length of a second string — a status line |
| `+0x1b` | `u8` | length of a third string |
| `+0x1c` | | the **icon block**, then the three strings in order |

Record length is `round4(0x1c + icon_len + name_len + len2 + len3)`.

`CONFIRMED` against two different servers — our 1.620 test server and a public
1.6xx server whose 101 carries five users, two of them without icons and two at
different colour depths (`captures/preterhuman/user-101.bin`). The walk consumes
that payload exactly.

An earlier draft placed the icon at a fixed `+0x27` for 512 bytes with the name
at `+0x227`. That is a **coincidence of one icon size**: every user on our test
server carried the same 523-byte default icon, and `0x1c + 523 = 0x227`. Against
a server where icons vary — or where a user has none — the walk desynchronises
on the first record and every later name is garbage. The `+0x0c` length is what
makes the field variable.

`CONFIRMED` — **the two colours.** The original client's Settings window has
"Foreground Color" and "Background Color" beside the name and icon, each with a
hex field. Setting foreground `00FF00` and background `0000FF` and reading the
resulting record back gives `+0x0e = 00 ff 00` and `+0x11 = 00 00 ff`
(`captures/user-101-colors.bin`). The values on a public server agree with what
its client draws: `xen` is `#ff0000` on `#ffffff` and appears in red, and a
client that has never been given colours sends `#000000` on `#ffcc00`, which is
the amber the Settings window shows by default.

The same two fields travel outbound in **100 Set Identity**, whose payload is a
user record in this shape — which is how a client tells the server what it
picked. `CONFIRMED` — **the icon travels the same way**: replacing the icon
block in a 100 payload (and its length at +0x0c) changes the icon everyone
sees. Sending a 32x32 three-colour icon and reading our own record back off the
server returns the same pixels and the same palette.

**The icon block**, when present:

| Offset | Type | Field |
|---|---|---|
| `+0x00` | `u8` | version (1 seen with 4bpp, 3 with 8bpp) |
| `+0x01` | `u8` | **palette entries minus one** |
| `+0x02` | | that many + 1 **RGB triples** |
| | | the 32x32 bitmap, **0-based** indices into that palette |

`CONFIRMED` — the count byte is one less than the number of entries and there is
no padding. An earlier revision read it as the entry count, skipped three pad
bytes, and treated index 0 as transparent. Those two mistakes cancel exactly in
the header size — `2 + 3n + 3` and `2 + 3(n+1)` are the same number — so every
icon decoded to the right *shape* with every colour off by one entry. A 4-colour
icon survives that almost unharmed; a 256-colour one comes out as confetti,
which is what made it visible. Rendering the icons to images settled it: under
the corrected rule `xen`'s icon is a clean Rubik's cube and the 106 banner reads
"higher intellect @ altexxanetworks". 106 Server Icon (§6.1a) carries the same
convention and had the same bug.

`CONFIRMED` — **the palette travels with the icon**; it is not a client-side
table, as an earlier note guessed. Captured palettes: 2 entries
(`#ffffff`, `#ffcc00`) for the stock icon, 8 for one user, 255 for another.

`CONFIRMED` — **the depth follows the palette size.** Up to 16 colours are
packed two pixels per byte (512 bytes, high nibble first); more take a byte each
(1024). Block length is `2 + 3*count + 3 + bitmap`, which reproduces all three
captured sizes exactly (523, 541, 1794).

`SUPERSEDED` — an earlier revision read **pixel indices as 1-based**, reasoning
that every captured icon's highest index equals its palette count exactly, so
index 0 was unused and transparent. That observation is real and it is the trap:
it is equally true of a 0-based index into a palette whose count byte is one
less than the number of entries, which is what the table above records. The two
readings cancel in the header size and differ by one entry in every colour. See
the correction note above; this paragraph is kept because the old reasoning is
what a reader will otherwise reconstruct from the same capture.

`CONFIRMED` — the icon is 32x32; the 1.520 manual states it outright and every
captured bitmap is exactly 1024 pixels.

### 6.1a Type 106 — Server Icon

The banner a server shows its clients on connect. Haxial's feature list gives
the size as 152x40; the payload states it itself.

| Offset | Type | Field |
|---|---|---|
| `+0x00` | `u8` | version (1) |
| `+0x01` | `u8` | width |
| `+0x02` | `u8` | height |
| `+0x03` | `u8` | bits per pixel |
| `+0x04` | `u8` | `??` (0) |
| `+0x05` | `u8` | **palette entries minus one** |
| `+0x06` | | that many + 1 **RGB triples**, then the bitmap, **0-based** |

`CONFIRMED` — a public server's banner is 6188 bytes: a 108-byte header
(`6 + 3x34`) and 6080 pixels, which is exactly 152x40 at 8bpp
(`captures/public/server-106.bin`).

**This table read `palette entry count`, `3 pad bytes` and 1-based indices until
2026-08-24**, which is the pre-correction reading of §6.1 — the very thing §6.1's
own note says of it: *"106 Server Icon (§6.1a) carries the same convention and
had the same bug."* The note was written and the table it names was never
changed, so this section outlived its own correction by six weeks. The header
size is identical either way (`6 + 3n + 3` = `6 + 3(n+1)` = 108), which is why
nothing caught it.

Three independent proofs of the corrected reading, all on the one captured
banner:

* the three bytes the old table called padding are `8f 8f 8f` — a grey that
  belongs to the ramp entries 25-33 form, not the `00 00 00` a pad would be;
* every pixel then indexes a colour that exists, index 33 among them, where the
  old reading leaves a hole;
* the picture reads *"higher intellect @ altexxanetworks"*, and
  `impl/kdx/messages.py::parse_server_icon` — written independently and earlier —
  already decodes it this way, its docstring saying "palette entries **minus
  one** … indices being 0-based".

A one-entry palette shift is nearly invisible on a two-colour icon and obvious on
a 34-entry ramp, which is why `captures/rust13/gui-banner-strip.png` draws the
banner over its palette: a shift shows as a break in the ramp long before it
shows in the picture.

Note this is *not* the same header as the user icon block (§6.1), which omits
width, height and depth because a user icon is always 32x32 and its depth
follows the palette size. A server banner is not a fixed size, so it says so.

### 6.2 Type 105 — Server Info

86-byte payload:

| Offset | Bytes | Reading |
|---|---|---|
| `0x00` | 32 bytes, high entropy | `??` — server identity/key material, not a SHA-1 digest (wrong length) |
| `0x20` | `00000000 00000001 06540001` | `??` |
| `0x2c` | 24 zero bytes | `??` |
| `0x44` | `00000002` | `??` |
| `0x48` | `0a 00 00 00` | length of the following string (10) — encoding ambiguous |
| `0x4c` | `4e657720536572766572` | `"New Server"` — the server name |

`GUESS` — string encoding. The name is 10 bytes with **no trailing NUL**, and
the byte `0x0a` sits four bytes before it. That is consistent with either a `u8`
length followed by three reserved bytes, or a **little-endian** `u32` length —
which would make the protocol mixed-endian, since the frame header (§3.1) is
demonstrably big-endian. Both readings fit one sample.

Type 101 (§6.1) does **not** settle this, and it was worth checking that it
might: there the name is NUL-terminated with no adjacent prefix at all. So the
two messages do not share one string convention, and no single rule can be
inferred from these two samples. Either the encoding is per-field rather than
protocol-wide, or one of the two readings is wrong about what the bytes mean.

*Experiment:* rename the server to a 1-character and then a 300-character name
and re-capture. A `u8` length saturates at 255; a `u32 LE` does not; and the byte
order becomes unambiguous at length ≥ 256. Run the parallel user-name experiment
from §6.1 at the same time, so the two fields can be compared under one change.

Note both differ again from the static literal format (`[len:u8][chars][NUL]`,
§2) and from the settings-file format, which groups lengths in a table away from
the string bodies. Several conventions coexist in one program — which is exactly
why the wire encoding must be measured rather than assumed.

### 6.3 Type 401 — File List

`u32be` entry count at `0x00`, then one **variable-length** record per entry.

Each record, offsets relative to the record start:

| Rec off | Type | Reading |
|---|---|---|
| `+0x00` | `u64be` | **size in bytes** — 64-bit (folders report `0x1000`) |
| `+0x08` | `u64be` | **created** — ms since 1900-01-01 |
| `+0x10` | `u64be` | **modified** — same encoding |
| `+0x18`–`+0x1f` | | `??` — zeros |
| `+0x20` | `u32be` | **kind: bit 0 set means a file**; anything else is a container |
| `+0x24`–`+0x2b` | | `??` — zeros |
| `+0x2c` | `u32be` | `0000ffff` on folders, 0 on files |
| `+0x30` | `u16be` | `??` — `0x2b`/`0x2c` on the two root folders, 0 elsewhere |
| `+0x34` | `u8` | folder subtype: `05` Uploads, `04` Drop Box, `03` plain; 0 on files |
| `+0x35` | `u8` | **length of string 1** (the name) |
| `+0x36` | `u8` | **length of string 2** (type tag) |
| `+0x37` | `u8` | **length of string 3** (0 in all captures) |
| `+0x38` | | the string bodies, in order, then padding to a 4-byte boundary |

`CONFIRMED` — **the size is a `u64be` spanning `+0x00`–`+0x07`**, not a `u32` at
`+0x04`. Every capture showed a zero at `+0x00` because every file observed was
under 4 GiB, which makes the two readings identical; a 5 GiB sparse file
separates them, and the old reading returns 1 GiB. Haxial's own feature page
claims *"huge multi-terabyte sized files (64-bit)"*, which is consistent.

`CONFIRMED` — **records are variable-length and carry a table of string
lengths**, the §6.1 convention applied per record. Record length is
`round4(0x38 + sum of the three lengths)`.

An earlier draft described a fixed **72-byte** record with just a name. That
works only for entries carrying a single string — folders — and desynchronises
the walk on the first file, because files also carry a type tag. It was derived
from a capture containing nothing but folders. Verified by uploading files of
deliberately distinct sizes into a folder alongside a subfolder and walking the
reply: the walk consumes the payload exactly (292 of 292 bytes) and the sizes
come back as uploaded.

| Entry | kind | size | type tag | modified |
|---|---|---|---|---|
| `small.bin` | file | 3 | `exttype/bin` | 2026-08-16 07:36:56 |
| `mid.bin` | file | 1234 | `exttype/bin` | 2026-08-16 07:36:57 |
| `big.bin.prt` | file | 0 | | 2026-08-16 07:36:58 |
| `ProbeFolder` | folder | 4096 | | 2026-08-16 07:36:55 |

`CONFIRMED` — **timestamps are `u64be` milliseconds since 1900-01-01 UTC.**
Successive entries differ by exactly `0x3e8` (1000) per second of wall clock, and
the captured value resolves to the run's real date under a 1900 epoch and no
other tried (1970 gives 2096, 1904 gives 2030). An earlier draft read the *low*
dword alone as a Unix time, got 2008 for a 2026 capture, and recorded the
mismatch as unexplained — the field is 64-bit, and the high dword (`0x3a2`) is
not padding.

`CONFIRMED` — **test bit 0, not equality.** Files are `0x00000001`; containers
appear as `0x00000002`, `0x01000002` and — on a public server's top-level share
— `0x00000044`, which was displayed as an unopenable file until the test was
widened. Requesting a listing for that entry returns 184 children, so it is
certainly a folder. Treating an unknown kind as a container also fails safely:
at worst the listing comes back empty, rather than a real folder being
unreachable.

`LIKELY` — string 2 is a derived type tag rather than the MIME type sent at
upload: files uploaded as `application/octet-stream` came back as
`exttype/bin`, following the extension.

`CONFIRMED` — `+0x30` **is a folder-access item handle**, and 0 means "this
folder has no §7.8 item". The earlier reading saw `0x2b`/`0x2c` on the two root
folders and 0 on a folder made during the test and concluded it was "not a
general id" — the pattern was right and the conclusion one step short. The
vendor's own **1107** returns `DB → 0x2c` and `UL → 0x2b`, exactly the values in
its 401, so §7.8's claim that the two share ids is confirmed against the vendor
rather than inferred.

It matters more than a spare field looks: **the client draws the folder's icon
from it**. Our Rust server invented ids and the client rendered ordinary
folders as **warning triangles**, `Uploads` as a **stop sign** and `Admin
Dropbox` as a **speech bubble**; a subfolder from the same server, which
correctly sent 0, drew as a folder.

It is a **direct selector, not a handle the client resolves**. An earlier
draft of this paragraph said the client looks the id up in the folder-access
list — it does not. Across two sessions the client never sent a 1106, yet drew
three distinct pictures for the three ids 0, 1 and 2, and the vendor's own
`0x2b`/`0x2c` draw as an uploads folder and a drop box. So the value carries
the meaning by itself, and an invented id is never harmless.

The values to send are the vendor's: a folder with a §7.8 item sends **that
item's linked folder id** — its own 1107 gives `UL → 0x2b` and `DB → 0x2c`,
matching its 401 exactly — and everything else sends 0.

Implemented as `messages.parse_file_record` / `parse_file_list`; probe
`impl/filelist_probe.py`, harness `docker/filelist.sh`.

### 6.4 Type 203 — Chat Window Info

Sent when a client joins a chat, describing the room it landed in.

| Offset | Type | Field |
|---|---|---|
| `+0x00` | `u64be` | timestamp (ms since 1900, §6.3) |
| `+0x08` | `u32be` | chat id |
| `+0x14` | `u16be` | **flags** — 1 private, 2 voice |
| `+0x16` | `u16be` | **member count** |
| `+0x20` | `u8` | name length |
| `+0x24` | `u32be` × count | the members' **user ids** |
| after | | the chat name |

Length is `0x24 + 4*count + name_len`.

`CONFIRMED` — **the member count is a `u16be` at `+0x16`, not a `u32be` at
`+0x14`**, and the half-word in front of it is the flags. Both readings agree on
every capture in this tree, because every one of them is a **permanent** room,
where the flags are zero and a `u32be` at `+0x14` is the count with two leading
zero bytes. They part on the first private or voice room: a private 203 reads
`00 01 00 02` there and a voice one `00 02 00 01`, so the old reading sees a
member count of 65,538 or 131,073, fails its own bounds check, and the record is
**dropped in silence**. A client reading it that way loses the 203 for every
private and every voice chat it joins, and shows an empty room.

This is the same shape as §6.1a and §7.9: a field whose two readings agree on
every sample anyone happened to take. The condition that separates them here is
not size or spelling but the *kind* of room, and nothing in the tree had one.

`CONFIRMED` against two servers. An earlier draft recorded a **fixed 51 bytes**,
which is that formula with one member and an 11-character name — the only case
our test server ever produced, because nobody else was in the room. A public
server's *Public Chat* with four people in it is **63 bytes**, and the four ids
at `+0x24` match the four users its 101 User List reports
(`captures/public/chat-203.bin`).

### 6.5 Type 208 — Receive Chat Text

25-byte payload, broadcast to the room when a user sends chat
(`captures/session-chat4.log`). Text `CHATMARKER123` (13 bytes):

```
0000  00 00 00 01  00 00 00 01  00 00 00 00  43 48 41 54   ...........CHAT
0010  4d 41 52 4b  45 52 31 32  33                          MARKER123
```

| Offset | Bytes | Reading |
|---|---|---|
| `0x00` | `00000001` | **chat id** (1 = public chat, matching §6.4) |
| `0x04` | `00000001` | `LIKELY` **sender user id** |
| `0x08` | `00000000` | `??` — flags/style |
| `0x0c`… | `"CHATMARKER123"` | **message text**, to end of payload |

`CONFIRMED` — the message text carries **no length prefix and no terminator**; it
is simply the remainder of the payload (`payload_len − 12` bytes). This is a
second, distinct string convention:

- **Length-table strings** (User List §6.1, File List §6.3, Chat Window Info
  §6.4): used when other fields follow the string; length in a header table,
  body grouped at the end.
- **Tail strings** (Chat Text here): used when the string is the last field; no
  length is stored because the frame length (§3.1) already bounds it.

So a decoder must know, per field, which form applies — the message layout
dictates it. This also means the >255 width question (§6.1) can be sidestepped
for tail strings: their length comes from the 32-bit frame length, so chat text
and news bodies are not capped at 255.

### 6.6 Type 114 — Extra Server Info

132-byte response to Get Extra Server Info (113); captured live by the clean-room
client (`impl/catalog_probe.py`).

| Offset | Bytes | Reading |
|---|---|---|
| `0x00`–`0x0f` | zero | `??` |
| `0x10` | `000003a2 4eb96bea` | `??` — the recurring `0x3a2` constant + a 32-bit handle/time |
| `0x18` | `000003a2 4eb9a765` | `??` — same shape, second value |
| `0x20` | `0000000f 00001000 000003e8` | `??` — small ints (15, 0x1000, 1000) |
| `0x2c` | `54` (=84) | **length** of the OS string that follows |
| `0x30`… | `"Linux 6.8.0-117-generic …"` | **OS uname string**, `length` bytes, to end of payload |

`CONFIRMED` — the trailing OS string is `uname`-style and its length (84) is at
`0x2c`; it is a tail field bounded by the payload length.

### 6.7 Type 171 — Server Settings Info

216-byte response to Get Server Settings (170). Its body **is the `%KDXSSTG`
settings blob** — the same format the server persists to disk (`KDXServer.stg`),
opening with the magic `25 4b 44 58 53 53 54 47` (`%KDXSSTG`) and ending with the
server name (`"New Server"`). So the on-wire settings message and the on-disk
settings file share one serialisation.

`CONFIRMED` — the fields broken out (`captures/srv-171.bin`,
`captures/settings-rx-171.bin`):

| Offset | Type | Field |
|---|---|---|
| `+0x00` | 8 bytes | magic `%KDXSSTG` |
| `+0x0c` | `u32be` | header size, always `0x70` = 112 |
| `+0x10` | `u32be` | body size — `strings_end - 112` |
| `+0x14`, `+0x1c`, `+0x24` | `u32be` | `strings_end` |
| `+0x96` | `u16be` | **listen port** (`0x29cc` = 10700) |
| `+0xc2` | `u8` | length of the **server name** |
| `+0xc3` | `u8` | length of the **description** |
| `+0xc5` | `u8` | length of the **address** |
| `+0xcc` | | those three strings, end to end, in that order |

`strings_end` is `round4(0xcc + the three lengths)` and is the blob's length.

`CONFIRMED` — **there are three strings, not twelve, and the twelve bytes at
`+0xc0` are not a length table.** This entry used to describe `+0xc0` as a
`u8[12]` string-length table with the strings following "in table order", and
to sum all twelve to find `strings_end`. On every blob anyone had, only index 2
was non-zero, so that rule and the true one give the same answer and nothing
could tell them apart.

Driving a stock 1.620 server tells them apart (`captures/rust-sstg/EVIDENCE.txt`,
`probes/sstg_map.py` and `sstg_offsets.py`). A marker written into each of the
twelve indices in turn, through a 172, and read back from the server's own
re-serialisation:

- indices **2, 3 and 5** come back in place;
- the other **nine are dropped** — the server does not read them;
- a four-byte filler at index 0, 1 or 4 is **not skipped**: it lands *inside*
  the next string the server reads (`AAAA` before a six-byte address made the
  server read the address as `AAAAHO`). So the three strings are laid end to
  end from `+0xcc` and nothing else contributes to their offsets.

The three are exactly the three text boxes of the vendor's own *Server Settings
→ General* panel, in its order — **Server Name**, **Description**, **Address**.
Its documentation on the third: *"Here you can type the DNS address of your
server, if your server has one… Any address you type here will show in the 'Get
Server Info' command"*, port included when it is not the default
(`mydnsaddress.com:1234`). That is the confirmation from the other side:
writing `+0xc5` and reconnecting makes §6.2's **105 Server Info** return it as
the third string, the one this document calls `hostname`.

The rest of the *General* panel — Server Icon (152x40, and therefore §6.1a's
banner) and Total Outgoing Speed Limit — is not in the string area, and neither
are the port boxes or the greeting (§6.7a). Those sections are `OPEN`; a stock
`KDXServer.stg` is 476 bytes against the 216-byte 171, so there is more of the
file than the wire message carries.

### 6.7a Type 172 — Set Server Settings

`CONFIRMED` — settings are written **whole**: the client sends the entire
`%KDXSSTG` blob back as a 172 and the server replies with an empty **173**.
There is no per-field update message. A client must therefore read 171 first
and edit the blob it was given, which is also what keeps the parts nobody has
decoded — greeting, allow/deny lists, trackers, history — intact.

The write blob differs from the read blob in a fixed, content-independent way.
Saving *unchanged* settings from the original client produced a 172 that
differs from the 171 it had just received in exactly five bytes plus a
four-byte tail:

| Offset | in 171 | in 172 |
|---|---|---|
| `+0x28` | 0 | 4 |
| `+0x34` | `strings_end` | `strings_end + 4` |
| `+0x44` | `strings_end` | 0 |
| `+0x68` | a status word the server fills in | 0 |
| tail | — | four zero bytes appended |

`impl/kdx/messages.py:build_server_settings` applies exactly that
transformation and **reproduces the original client's Save byte-for-byte** from
the server's own 171 (`tests/test_settings.py`).

`CONFIRMED` — writing works end to end against a real server: renaming through
172 and re-reading through 170 returns the new name and description, and
changing `+0x96` to 10777 makes the server bind **10777** after a restart, so
the blob is persisted and acted on rather than merely echoed.

The builder **refuses** a blob carrying bytes after the string area rather than
rewriting the length words and dropping them. No such blob has been seen — a
stock server's section offsets all point at the end — but a server with a
greeting or an address list would produce one, and losing it silently would
corrupt that server's settings.

### 6.7b Type 153 — User Info

Response to Get User Info (152, `u32be` user id): everything the original
client's *User Info* window shows about one connected user. A fixed header, then
five `u8` string lengths at irregular offsets with the bodies concatenated from
`+0x44`, the record padded to a 4-byte boundary.

| Offset | Type | Field |
|---|---|---|
| `+0x00` | `u32be` | user id |
| `+0x08` | `u64be` | connect time (ms since 1900, §6.3) |
| `+0x10` | `u64be` | `??` timestamp |
| `+0x18` | `u64be` | `??` timestamp — changes between reads, so `LIKELY` last activity |
| `+0x3b` | `u8` | length of string 1 — **address** (`"127.0.0.1:47604"`) |
| `+0x3d` | `u8` | length of string 2 — **nickname** (the Set Identity name) |
| `+0x3f` | `u8` | length of string 3 — **account real name** |
| `+0x40` | `u8` | length of string 4 — **login** |
| `+0x41` | `u8` | length of string 5 — **account class name** |
| `+0x44` | | the five bodies in order |

`CONFIRMED` — record length is `round4(0x44 + sum of the five lengths)`, exact
on four captures with nicknames of 2, 3, 8 and 19 characters.

`CONFIRMED` — **the five strings were disambiguated by making each different.**
On a stock server `admin`'s real name is `"Administrator"` and so is its class
name, so strings 3 and 5 are identical and a swapped mapping would pass
unnoticed; setting the account's real name to `"Zed Realname"` separates them
(`captures/user-153-dave.bin`). Implemented as `messages.parse_user_info`.

### 6.8 Type 215 — Chat List

Response to Get Chat List (214, empty request). A `u32` count then one record per
chat, each ending in two adjacent length-prefixed strings:

| Field | Bytes | Reading |
|---|---|---|
| count | u32be | number of chats |
| per chat: `chat_id` | u32be | chat id (join with type 202) |
| … 14 bytes | | `??` flags/state |
| `name_len` | u8 | at record+0x12 |
| `desc_len` | u8 | at record+0x13 |
| `name` | name_len | chat name |
| `desc` | desc_len | description |

`CONFIRMED` — a fresh server lists three: `Public Chat` / "For all users"
(id 1), `Voice Chat` / "Voice Chat with anyone who joins this chat" (id 2),
`Admin Lounge` / "For the administrators only!" (id 3).

`CONFIRMED` — **the three stock rooms have small sequential ids, but a chat
created with 217 does not.** A room created live came back with id
`1993642396`, so a client must take the id from the 215 record rather than
assuming it continues 1, 2, 3. Joining that id with 202 and sending 207 to it
works normally (verified: a second client joined the same id and received the
text).

### 6.9 Type 216 — Create Private Chat (R)

Response to Create Private Chat (200, empty request); 49 bytes for the stock
name:

| Offset | Type | Field |
|---|---|---|
| `+0x08` | 8 bytes | chat token; its **first `u32be` is the chat id** |
| `+0x20` | `u8` | name length |
| `+0x28` | | name (`"Private 1"`) |

`CONFIRMED` — the token's first word is the id to join and address the chat, not
just an invite reference: joining it with 202 and sending 207 to it delivered
the text to a second client that had joined the same id. Like a 217-created
room, the id is large and unrelated to the stock 1/2/3 (`0x3ebf02ac` in one
capture). Implemented as `messages.parse_private_chat`.

### 6.10 Chat presence & broadcasts

Captured with two clean-room clients (`impl/two_client.py`): one joins and
listens while the other acts.

- **Type 103 — User Joined** (server-level): when any user connects, all clients
  receive one record in the User List format (§6.1) with the new user's icon and
  name (556 bytes for a 5-character name; the record length follows the §6.1
  rule).
- **Type 104 — User Departed** is **not** the mirror of 103. `CONFIRMED` — it is
  an **8-byte** payload: `user_id` (`u32be`) then a constant word. Only the id is
  sent, since the client already holds the record. The trailing word read
  `07000000` for every departure kind tested — clean socket close, admin kick
  (§7.10), and kick with the ban flag — so it is **not** a reason code. An
  earlier draft called 104 a mirror of 103; that was an assumption, and a reader
  that expects a record drops every departure on the floor.
- **Type 205 — Chat User Joined** / **206 Chat User Departed** (12 bytes):
  `chat_id` (u32be) then `user_id` (u32be), sent to chat members when someone
  joins or leaves that chat. Confirmed 205 = `00000001 00000002 00000000`
  (chat 1, user 2, flags).

`GUESS` — Set Chat Topic (209) / Chat Topic Changed (210) and Chat Invite
(211/212) are not yet confirmed; the topic request format resisted several
guesses and needs a GUI capture or handler read. Recorded as open.

## 7. Request routing (server)

`CONFIRMED` — the server routes decrypted inbound messages in
`fcn.0804fdac`, a long `cmp <type>` chain that maps each request opcode to its
handler. The map (38 entries) is in `analysis/router-map.json`.

**It is NOT the authoritative list of which requests exist**, though this
paragraph said so until 2026-08-24. **201 Delete Chat, 204 Leave Chat, 217
Create Chat and 220 Set Chat are absent from it and all four demonstrably
work** against a stock server. Whatever `fcn.0804fdac` is, it is not the whole
dispatch — a second router, an inlined range, or a table this extraction missed.
Treat the map as *evidence that an opcode exists*, never as evidence that one
does not: a request missing from it has to be tried before it is called
unsupported. The four above were, and the absence meant nothing.
Extracted with the recipe in `analysis/asm-router-0804fdac.txt`.

This resolved a long-standing confusion: several requests appeared to be
"silently ignored" when in fact the wrong opcode was being sent. For example the
newsgroup list request is **605**, not 121 (121 is unassigned in the request
router); the account list is **512**, the account-class list **505**.

Selected request → handler mappings:

| Opcode | Request | Handler |
|---|---|---|
| 100 | Set Identity | `0x0804b304` |
| 200 | Create Private Chat | `0x08058420` |
| 202 | Join Chat | `0x08058710` |
| 207 | Send Chat Text | `0x08058d74` |
| 209 | Set Chat Topic | `0x08058eac` |
| 214 | Get Chat List | `0x080594dc` |
| 218 | Get Chat | `0x08059be8` |
| 400 | Get File List | `0x0804d938` |
| 409 | Get File/Folder Info | `0x0804ef00` |
| 505 | Get Account Class List | `0x0805572c` |
| 512 | Get Account List | `0x080566bc` |
| 605 | Get Newsgroup List | `0x0805d038` |
| 609 | Get News Message | `0x0805d54c` |
| 611 | Post News Message | `0x0805d758` |
| 802 | Get Process List | `0x0805b454` |

### 7.1 Newly confirmed responses (empty request payload)

All of the following answer a request with an **empty payload**:

- **606 Newsgroup List** — `u32` count, then records ending in a `u8`-length
  name at record+0x14. Fresh server: one group, `"General News"`.
- **513 Account List** — `u32` count, then a 0x28-byte record per account.
  `SUPERSEDED` — this entry read the two `u8` string lengths at **+0x1c/+0x1d**
  and the second string as the **class**; both are wrong and §7.5 has the
  measured record. The lengths are at +0x24/+0x25, the second string is the
  account's **real name**, and the class arrives as a `u8` id at +0x20. Fresh
  server: `admin`/"Administrator", `guest`/"Guest" — which is exactly why the
  wrong reading survived, since those real names *are* their class names.
- **506 Account Class List** — the class table: `Administrator`, `User`,
  `Guest`, `Custom Class 1…9`.
- **803 Process List** — the server host's process table (command line + user).
  Note this exposes the host's running processes to any client permitted to ask.
- **219 Chat Info** (request 218 with `u32` chat id) — chat record with name and
  description (`"Public Chat"` / `"For all users"`).
- `CONFIRMED` — **a real server sends Server Info (105) only after the client
sends 100 Set Identity.** A client that logs in and waits gets 101 and nothing
else, so its transfer key - which arrives in 105 (§7.4) - never turns up and no
download can start. Ours sends 105 unprompted, which the original client
accepts; a *client* must not assume the order.

**410 File/Folder Info** (request 409) — item record ending in a name and a
  type string. With an **empty** 409 payload the reply describes the *volume*
  (`"Default"` / `"folder"`, 77 bytes); with a one-component path it describes
  that item (82 bytes for `Uploads [UL]`).

`CONFIRMED` (static, `fcn.0804ef00`) — **when 409 answers 422 Volume Info
instead of 410.** Three conditions must hold together:

1. the object the handler resolves at entry has **kind 5**, which
   `fcn.0804d454` returns iff `byte[obj+0x46] & 0x02` — i.e. the object is a
   **volume**;
2. the payload length is **> 2** (`cmp dword [arg_14h], 2 ; jbe` falls back to
   the 410 path);
3. the payload's **first `u16be` is 1** — a one-component path
   (`mov ax, word [edx] ; bswap ; dec ax ; jnz` back to the 410 path).

The reply is then built as `0x54 + len1 + len2` bytes — a `0x54` header followed
by three `u8`-length strings — and sent with opcode `0x1a6`.

`SUPERSEDED` — this puzzle is moot: **422 is not a request at all.** The server
binary only ever *pushes* 422, never compares against it (see the negative
confirmation in §7.11), so no payload can satisfy these conditions because
nothing is meant to. Kept because the handler analysis below is still the
evidence for what 422 *is*.

The original question was how to satisfy all three at once **on a stock server**.
Conditions 2 and 3 are trivial, but the two reachable objects are mutually
exclusive: an
empty payload resolves to the volume yet fails (2), while any one-component path
satisfies (2) and (3) and resolves to a folder, which is not kind 5. Live
results, with the type-1 refusal subcodes:

| 409 payload | Result |
|---|---|
| empty | 410, 77 bytes — the volume `Default` |
| count 0 (2 bytes) | refused, subcode `0x000a` |
| count 1, empty name | refused, subcode `0x000a` |
| count 1, `"Default"` | refused, subcode `0x0066` (not found) |
| count 1, `Uploads [UL]` | 410, 82 bytes — a folder |

`LIKELY` — the missing ingredient is a server sharing **more than one volume**.
A stock server shares a single folder, so the client's root listing *is* that
volume's contents and no path component ever names a volume. With two or more
shared folders the root would list volumes, and a one-component path naming one
would resolve to a kind-5 object and satisfy all three conditions at once.
*Experiment:* add a second shared folder through Server Settings (§7.10) or the
settings file, then repeat the table above.

### 7.2 News subsystem

`CONFIRMED` — request/response pairs, all verified live with the clean-room
client (`impl/news*.py`):

| Request | Payload | Response |
|---|---|---|
| 605 Get Newsgroup List | empty | 606 Newsgroup List |
| 602 Get Newsgroup | `u32be` group id | 603 Newsgroup Info |
| 607 Get News Messages | `u32be` group id | 608 News Messages |
| 611 Post News Message | see below | 613 News Message Posted — **pushed**, to every client and the poster alike, not a reply (§7.6) |

**606 Newsgroup List** — `u32be` count, then per-group records; the group **id**
is a `u32be` at record+0x08 (a `u64be` server timestamp precedes it), the name
length is a `u8` at record+0x16, the **description length a `u8` at record+0x17**,
and the two strings follow at +0x18, each record padded to a 4-byte boundary. A
fresh server has one group, General News, id 1. (*Offsets re-confirmed against a
live 606 capture: group id 1 at record+0x08, name length 0x0c at record+0x16,
name at +0x18.*)

`CONFIRMED` — **+0x17 is the description length and not a pad byte.** An earlier
draft called it padding, which survives only because a fresh server's one group
has no description and a zero there reads like a pad. A public server's list
settles it: `captures/preterhuman/news-606.bin` holds four groups whose
descriptions are real text ("Post servers and sites with related content.") and
the walk consumes exactly 272 of 272 bytes with the description-aware stride.
Read as padding it desynchronises on the second record — which is the whole
newsgroup list lost, for a server that bothered to describe its groups.

**603 Newsgroup Info** — the group record of §7.6. It carries two `u32be`
**access masks** — read at `+0x18`, post at `+0x1c`, bit 31 = class 0 — the
newest post's timestamp at `+0x10` (the same `u64be` the 606 record carries at
`+0x00`, zero until the group has a post), the post count at `+0x30`, and eight
bytes at `+0x20` whose meaning is `OPEN`. An earlier draft read `+0x18`
and `+0x20` as two 8-byte per-class bitmaps; §7.6 records why that was wrong and
what believing it cost.

**608 News Messages** — a **0x10-byte** payload header, then one **uniform**
record per message. `CONFIRMED` against live captures
(`captures/news-608.bin`, `news-608-long.bin`): the walk consumes each payload
exactly.

```
header  +0x00  u32be  newsgroup id
        +0x04  u32be  7  <- constant so far; conditions varied below
        +0x08  u32be  0
        +0x0c  u32be  message count        <- the count
record  +0x00  u64be  timestamp (ms since 1900, §6.3)
        +0x08  u32be  newsgroup id         <- the group, NOT a constant 1
        +0x0c  u32be  message id           (1-based; a fresh vendor group's
                                            first post is 2, below)
        +0x10  u32be  0     +0x14  u32be  0
        +0x18  u16be  body length
        +0x1c  u8 poster NAME len   +0x1d  u8 poster LOGIN len   +0x1e  u8 title len
        +0x20  <name><login><title><body>, padded to a 4-byte boundary
```

`CONFIRMED` — **record `+0x08` is the newsgroup id, and not a constant 1.**
Three newsgroups created fresh on a stock vendor server, one post each, ids
chosen so that no reading can coincide (`captures/rust5/plus08-is-groupid.txt`):

| group | id | 608 header `+0x00` | record `+0x08` | record `+0x0c` (message id) |
|---|---|---|---|---|
| `P08-a` | 3 | 3 | `00000003` | `00000002` |
| `P08-b` | 4 | 4 | `00000004` | `00000002` |
| `P08-c` | 5 | 5 | `00000005` | `00000002` |

and a fourth group, id 2, every one of whose five records carries `00000002`
(`captures/rust5/probe608.txt`). The word tracks the group and nothing else: it
does not move between records of one group, it does not move when a post is a
reply, and it is not the message's id, which sits at `+0x0c` beside it.

**What the wrong reading rested on**, because this is the failure the front
matter now has a rule about. Every 608 this project had ever captured —
`captures/news-608.bin`, `news-608-long.bin`, `news-reply-608.bin`, nine records
between them — came from **group id 1**, the stock *General News*, where the
group id and a constant 1 are the same four bytes. The observation was written
into `rust/kdx-net/src/news.rs` as `MESSAGE_FLAG: u32 = 1` under the comment
*"1 in all nine captured records"* — a true sentence about the sample and a
false one about the protocol, and one that no round-trip test could contradict,
because the same constant was written and then read back. What it cost is in
§7.6: a client told that a post belongs to group 1 cannot file it under group 2,
and the News window never moves.

`LIKELY` — **a fresh vendor group numbers its first post 2, and both servers in
this tree now do too.** Four vendor groups have been created and posted to *under observation*
and every one of those first posts is id **2** —
`captures/rust5/plus08-is-groupid.txt`'s groups 3, 4 and 5, one post each, and
`captures/rust5/news-vendor.txt`'s group 2, whose three posts arrive as 613
pushes numbered 2, 3, 4 with counts 1, 2, 3 — while this tree's server numbers
the same three posts 1, 2, 3 at the time (`captures/rust5/news-ours.txt` records the state before this was matched; the
Rust server took `FIRST_MESSAGE_ID = 2` and `impl/kdxsrv` followed, so the
divergence in that capture is historical). A fifth group's
five surviving records also start at 2 (`captures/rust5/probe608.txt`), which
agrees without excluding a deleted id 1. The stock *General News*'s Welcome is
id 1, so 1 is a legal id and nothing global reserves it; the plausible reading
is a per-group counter incremented before it is used, with the Welcome post
planted in the store rather than posted through the counter. `LIKELY` because
those four observations fix the vendor's *behaviour* and not its mechanism. Nothing measured so far depends on the difference — a client
never invents a message id, it echoes the one a 613 push or a 608 record handed
it — which is why this is recorded and not copied. *Experiment before copying
it:* post, delete that post, post again, on both servers, and compare; if the
vendor's second post is 3 the counter never reuses an id, and a server that
renumbers from 1 after a delete will hand a client an id it already holds.

`LIKELY` — **the 7 at header `+0x04` is a constant and not a second count**, and
the entry says exactly which conditions have been varied, because `+0x08` two
paragraphs up is what happens when one does not. It is 7 in every vendor 608
whose header this project has actually printed: group id 1 with three messages
(`captures/news-608.bin`) and group id 2 with three and with five
(`captures/rust5/news-vendor.txt`, `probe608.txt`). So the group and the count
both move and the word does not. It stays `LIKELY` because that is two group ids
and two counts, the three fresh groups of `plus08-is-groupid.txt` were not
dumped with their header word, and a small number in a record header is exactly
the shape of a **record-format version** — which would move only with a *server*
version, and every capture here is of a 1.620 server. *Experiment:* a 608 out of
the Windows 1.600 server under Wine (§0 wants that run for the handshake anyway)
and a comparison of this word.

`CONFIRMED` — **the body length is 16 bits.** A 408-byte post read as a `u8` at
`+0x19` gives 152 (`408 & 0xff`), truncating the body and desynchronising the
walk so that every later message is garbage. Both readings agree only while
bodies stay under 256 bytes, which every early test post did.

`CONFIRMED` — **there is only one record shape**, and the stock Welcome post
uses it (as message id 1) with a 2092-byte body. An earlier draft described a
separate "laxer" Welcome layout requiring a content-sniffing fallback; that was
an artifact of a **0x18-byte misalignment** — reading the payload header as
0x28 bytes consumes the first record's timestamp, flag and id, which shifts
every field of that record by exactly 0x18 (`+0x18`→`+0x00`, `+0x1c`→`+0x04`,
`+0x20`→`+0x08`) and makes it look like a different structure. The header is
0x10 bytes and the "`+0x10` u64be server time, `+0x18`/`+0x1c` = 1, 1" fields
attributed to it are the Welcome record's own timestamp, flag and message id.

**611 Post News Message** — request layout read from the handler
(`0x0805d758`), which requires ≥16 bytes:

```
+0x00  u32be  newsgroup id
+0x0c  u16be  body length      (capped at 0x4000)
+0x0e  u8     title length     (capped at 0x80)
+0x10  title bytes, then body bytes
```

The 613 a post draws, and the 614 a 612 draws, are **pushes** and share one
12-byte payload — group id, message id, message count after the change. Both are
documented with the rest of the news notifications in **§7.6**, which is where an
implementation of 611/612 should read before it answers either. A 613 is also
not the end of the exchange: the vendor client answers it with a **609 Get News
Message** and renders the 610 that comes back, so a server that pushes a perfect
613 and then gets the 610 wrong is a server whose News windows never update.
§7.6 carries that sequence and the 610's byte table.

`CONFIRMED` — **there is no threading on the wire.** 611 carries a newsgroup,
a title and a body and nothing else: no parent id, no thread id, no reference
to the message being answered. A newsgroup is therefore a flat list, and a
reply is an ordinary post whose title says what it answers - the `Re:` prefix
is a client convention, not a protocol field. Checked rather than assumed:
posting a message and then a `Re:` answer to it through the real server and
reading the group back gives two records that differ only in their title,
timestamp and body (`captures/news-reply-608.bin`, made by
`impl/news_reply_probe.py`). The `u32be` at record `+0x08` is 1 in that capture
— which is the id of the group those two posts are in, not a flag (above) — and
the two at `+0x10`/`+0x14` are 0 for the answer exactly as for the original, so
none of them is a parent id. The conclusion survives the correction to `+0x08`:
a parent id would have to *differ* between an original and its answer, and every
one of those three words is identical in the two records.

`CONFIRMED` — a refused post is answered `1/20` and **nothing is pushed to
anybody**. Measured on a stock `KDXServer.lexe` with a watcher on a second
session (`captures/rust6/V-refused-611.txt`): the poster gets a reply-framed
type-1 naming 611, `00 01 00 14 00 00 02 63` followed by sixteen zero bytes; the
watcher hears no 613 and no 614; and the group's count is the same before and
after.

Two independent gates, not one (`captures/rust6/V-postmask-vendor.txt`):

| account | post mask `00000000` | post mask `ffffffff` |
| --- | --- | --- |
| administrator | 613 (accepted) | 613 (accepted) |
| holds *Can Post News* | `1/20` | 613 (accepted) |
| guest | `1/20` | `1/20` |

So the group's mask and the account's own *Can Post News* bit are checked
separately: satisfying either one alone is not enough.

**This paragraph previously read, under a `CONFIRMED` tag, that a well-formed
post "draws a 613 and is silently discarded" unless the class bit is set** — and
went on to say that what such a 613 carried was "not recovered", naming an
experiment to recover it. There is no such 613. The tag was inherited from a run
that never watched a second session, so it could not have distinguished "the
poster is told nothing" from "everyone is told". Read as written it had this
server tell a refused client exactly what it tells a successful one. It is the
fourth entry in this document falsified by varying a condition the original run
held fixed; see the methodology note in §1 on values recorded as constants from
captures that shared one condition.

`OPEN` — **why the post behind that observation was discarded.** The explanation
recorded with it, *"the stock `General News` group grants post rights to class 0
only"*, came from the superseded reading of `+0x20` as the post bitmap (§7.6).
Under the corrected reading the stock group's post mask at `+0x1c` is
`ffffffff` — every class — and the vendor client's own Edit dialog agrees. The
613-without-a-message behaviour was observed and the handler's `bit[class]` test
is read from the binary; it is only the class-0 story that does not survive.

### 7.3 File subsystem

`CONFIRMED` — **path encoding.** Recovered by capturing the real client
navigating into a folder (`captures/fb2-cli.log`). A path is:

```
u16be  component_count
then per component:  u16 0000 (type/pad), u8 length, then the name bytes
```

Examples: listing `Uploads [UL]` = `0001 0000 0c "Uploads [UL]"`; the two-part
path `Uploads [UL]/hello.txt` = `0002 0000 0c "Uploads [UL]" 0000 09 "hello.txt"`.
The `0000` prefixes **each** component (a single-component path makes the
per-component and per-message readings look identical — only multi-part paths
distinguish them). An empty payload means the server root. Implemented as `kdx.messages.build_path`.

`CONFIRMED` — **405 Move To Trash** is what the client's **Delete** command
sends (opcodes 404/406/408 are defined in the catalog but are **not dispatched**
by the 1.620 server — they fall through to the unknown-opcode path). Its body is
the **parent folder path followed by an item-name list**, both using the path
encoding above, so several items can be deleted at once:

```
0001 0000 0c "Uploads [UL]"      <- parent folder path
0001 0000 09 "alpha.txt"         <- item names
```

Verified live: the file disappears from the listing and from the server's disk.
Implemented as `kdx.messages.build_fs_items` / `Client.move_to_trash`.

`CONFIRMED` — **407 Move File/Folder** and **403 Create Alias** share a body that
puts the **destination folder path first**, then the same parent-path + name-list
pair:

```
<dest folder path>  <source parent path>  <item names>
```

Argument order matters: destination-last is rejected. Verified live — a moved file
disappears from the source listing and appears in the destination on disk, and an
alias appears in the destination. Implemented as `kdx.messages.build_fs_move` /
`Client.move_item` / `Client.create_alias`.

`CONFIRMED` — **411 Set File/Folder Info** is how the client **renames** (there is
no Rename command; you edit the name in the item's Get-Info window). Captured
from the real client:

```
0x34-byte header
  +0x28  u32be  1        (fields-present flag)
  +0x2e  u16be  length of the path block
  +0x31  u8     length of the new name
  +0x34  <full item path (§7.3)> <new name>
```

Verified live for both a file and a folder. Implemented as
`kdx.messages.build_set_file_info` / `Client.rename_item`.

`CONFIRMED` — **402 Create Folder** (captured from the real client): a 0x18-byte
header (`u16be` path-block length at +0x14, `u8` new-name length at +0x16, `u8`
owner-login length at +0x17), then the new folder name, the parent folder path
(the encoding above), and an optional owner login. Verified: the folder appears
in the listing and on the server's disk.

`CONFIRMED` — request/response pairs verified live:

| Request | Payload | Response |
|---|---|---|
| 400 Get File List | path (empty = root) | 401 File List |
| 409 Get File/Folder Info | path | 410 File/Folder Info |

**401 File List** — `u32be` count then variable-length records (§6.3). Recovered
completely by diffing our bytes against a live 1.620 server's listing of the
same items (`captures/real-401.bin`, `real-401-with-file.bin`):

| offset | field | folder | file |
|---|---|---|---|
| `+0x00` | `u64be` size | **4096**, not 0 | the real size |
| `+0x08`, `+0x10` | `u64be` created, modified | | |
| `+0x20` | `u32be` kind | `2`; the server's own share folders send `0x01000002` | `1` |
| `+0x2c` | `u32be` | `0x0000ffff` | `0` |
| `+0x30` | `u16be` item id | `0x2b`/`0x2c` on the server's own folders, else 0 | 0 |
| `+0x34` | `u8` subtype | `3` plain, `4` drop box, `5` uploads | `0x10` |
| `+0x35`–`+0x37` | three `u8` string lengths | | |
| `+0x38` | the strings, record padded to 4 | | |

A **listing carries no type string** — all three lengths after the name are
zero, on files as well as folders. The type only appears in 410 Info. A fresh
server root holds `Uploads [UL]` and `Admin Dropbox [DB]`; the `[UL]`/`[DB]`
suffixes are the upload/drop-box folder types named in the 1.520 manual.

**410 File/Folder Info** — item record ending in the item name and a type string
(`"folder"`). Confirmed for both the root (`"Default"`) and a named folder
(`"Uploads [UL]"`).

`SUPERSEDED` — **402 Create Folder** was `GUESS` here, asking for "a GUI capture
of the real client creating a folder (its context menu did not open under Xvfb
automation)". That capture was taken and the format is `CONFIRMED` in §7.3
above, verified against the listing and the server's disk. This entry is kept
only because the reasoning it records — the handler at `0x0804e0f8` requiring
≥0x17 bytes with a `u16` at +0x14 — is what the capture then confirmed, and
because an open question that has been answered somewhere else in the same
document is worse than no entry at all: it sends the next reader hunting for
something already in hand. That is exactly what it did, six weeks later, to
whoever wrote the `New Folder…` seam in the client's deferred-command table.

### 7.4 File transfers (download) — architecture

`CONFIRMED` — **transfers run on a separate TCP connection.** A download does
not use the logged-in control connection. The client opens a *new* connection to
the same host/port and performs the full standard handshake (opener / challenge /
token / token, §4.1a), then issues the download request and receives the file on
that connection. Confirmed by capture: during a download the client's socket
table shows a second fd whose first four records are 44 / 36 / 44 / 44 bytes —
the handshake shape — and whose token even carries a valid story slice.

Two details distinguish the transfer connection's opener from a login opener:

- the **login-name field (offset 36) is empty** — the server matches the
  connection to the pending transfer by other means, not the username;
- everything else (magics `%TXP`/`%KDX`, version, session words, token) is
  identical to a normal login.

**Request — 412 Download File.** Read from handler `0x8050984`. Requires download
permission (account flag `0x20` at `+0x45`) and a payload of **≥25 bytes**: a
**24-byte fixed header** followed by the standard path encoding (§7.3) of the
file to fetch. Without the 24-byte header the request is silently dropped, and a
header *longer* than 24 bytes is rejected with a type-1 error, so the length is
exact.

`CONFIRMED` — **a download cannot be resumed.** No field of the 412 header makes
the server start part-way through a file. Tested against a 4096-byte file whose
every 16-byte window is unique, so the starting offset of the reply is
identifiable: a candidate offset written as `u64be`/`u64le` at [8:16], `u32be`
at [8:12] or [12:16], `u64be` at [0:8] or [16:24], each with the flag byte set
and clear, always returns the whole file from offset 0. A client that has to
continue an interrupted download must fetch it again.

`CONFIRMED` — byte `+0x17` is a flag byte and only **bit 0** does anything:
with it set the server sends the file through a **second layer of the block
cipher**, inside the frame encryption it already has. The layer is applied in
the cipher's *decrypt* direction under the **transfer key**, so a client
recovers the file by ECB-*encrypting* what arrives:

```
wire     = frame_encrypt( D_transfer_key(file) )
recovered = E_transfer_key( frame_decrypt(wire) )
```

Found with chosen plaintext: a file of 256 zero bytes comes back as one
16-byte block repeated, which is ECB with a constant input, and that block
equals `D_k(0…0)` for the transfer key. It differs between sessions because the
transfer key does. Verified by fetching a 4096-byte file both ways: re-encrypting
the flagged copy reproduces the plain one byte-for-byte. Bits 1–7 change
nothing.

`CONFIRMED` — **under the double-encryption flag the 414's declared length is
the file's TRUE size, not the padded one.** There is no exception to §3.1 here:
the header field at `+0x0c` is the payload length *before* padding, and the flag
does not change what that field means. What the flag changes is who does the
padding — the file's own cipher layer has already rounded the payload up to a
multiple of 16 before the frame layer ever sees it — so **the padding is on the
wire either way and only the number in the header differs.** Measured with the
same file served by a stock vendor server and by this project's, one flagged
fetch each (`captures/rust4/frame_dump.py --double`; summary in
`captures/rust4/EVIDENCE.txt`, defect B):

| File size | vendor's 414 length | `round16`, which ours declared |
|---|---|---|
| 200,003 | 200,003 (`0x30d43`) | 200,016 (`0x30d50`) |
| 34 | 34 (`0x22`) | 48 (`0x30`) |

**The byte count on the wire is identical either way, which is exactly why this
survived every passing transfer test.** `round16` is idempotent: a payload
declared as 200,003 is padded to 200,016 by §3.2, and a payload declared as
200,016 is already a multiple of 16, so both lay down the same 200,016
ciphertext bytes after the header and the stream stays in sync. Two
implementations that make the same mistake round-trip perfectly, and an md5
check passes as long as the receiving side truncates to the size its *413*
reported. The only reader that can see the difference is one that sizes the
file from the 414 — and it sees it as 13 (or 14) trailing bytes of cipher
padding written into the file.

The rule for both ends: a server declares `len` and writes `round16(len)`; a
client ECB-**encrypts** all `round16(len)` payload bytes (the paragraph above)
and then truncates to `len`. Since a client that truncates never looks past
`len`, what the final short block holds under this flag is **no longer open**.
The experiment this paragraph asked for — one flagged fetch of a file whose size
is not a multiple of 16 from a stock vendor server, re-encrypted, tail read past
`len` — has been run (`captures/414-double-truesize-probe.log`): a 34-byte file's
414 declares 34, carries 48 bytes, and encrypting **all 48** under the transfer
key gives the file followed by fourteen **zero** bytes. The file's own cipher
layer is applied by the sender over the *padded* chunk, so it covers the fill and
its final block straddles the declared length.

That makes it a **reader rule, not a curiosity**: under this flag a client must
ECB-encrypt `round16(len)` bytes — the payload *and* the §3.2 padding region —
and trim to the 413's size only afterwards. Trimming first loses the last
`size % 16` bytes of the file irrecoverably, because they live in a cipher block
the reader has thrown away. A reader that drops the padding, as §3.1 says every
reader on a message link must, therefore cannot finish an encrypted download of
any file whose size is not a whole number of blocks.

`CONFIRMED` — **the vendor client refuses a 414 that declares the padded
length.** This was `OPEN`, on the grounds that *Encrypt File Transfers* is an
**Address Book entry** option rather than a Connect-dialog one
(`captures/rust4/enc-04-new-entry-dialog.png`) and the Address Book path had not
been driven. It is reachable: **a new Address Book entry has the box ticked by
default**, so the ordinary connect path through the Address Book *is* the
encrypted path. Driven against this project's server serving the same 34-byte
file, changing only the 414's length field:

| The 414 declared | The vendor 1.620 client did |
|---|---|
| 34, the true size | *"Finished. 34/sec, 34, 0:01"*; 34 bytes written, md5 identical to the source |
| 48, `round16(34)` | *"Error. 0/34"*, **no file written at all**, and a Local Error dialog: *"Received data that was invalid according to the protocol. (ID 4/116)"*, Operation *Download File (PFT)* |

So the padded declaration was never cosmetic: it **failed every
double-encrypted download of a file whose size is not a multiple of 16**, with
nothing written and a protocol complaint. Evidence:
`captures/filesrv-414/vendor-client-true-size-finished.png` and
`vendor-client-padded-declaration-4-116.png`, with the two text outcomes beside
them.

One warning about those text artifacts, because it is the sort of thing that
misleads a later reader: `vendor-client-true-size-ok.txt` ends with a hard-coded
line from its own drive script — *"the client sizes the file from the 413, so our
round16() frame length does not corrupt the download"*. That sentence is
**false**, and the run recorded in `vendor-client-padded-declaration.txt`
(*"nothing arrived"*) is the one that refutes it. The script printed its
conclusion rather than deriving it; only the two runs together say anything.

There is no resume flag here — `impl/` names the parameter `double_encrypt`.
Since the client chooses it, the option costs a server nothing to ignore and a
client nothing to leave off; it is presumably the "encrypted file transfer"
Haxial advertised, doubled up over the encryption every frame already carries.

**Reply — 413 Download File (R).** The frame's **field0 carries the transfer
reference**, which is the 412's (see the reply rule in §4). The payload is a
`0x4c`-byte header and two strings — 95 bytes for `hello.txt`, dumped whole from
a live server (`captures/real-413.bin`):

```
+0x00  u64be  file size in bytes           (0x28 = 40)
+0x18  u64be  created timestamp
+0x20  u64be  modified timestamp
+0x30  u32be  1                            (the "is a file" word, as in a listing)
+0x48  u8     name length
+0x49  u8     mime length, then two pad bytes
+0x4c  <name><mime>                        ("hello.txt", "text/plain")
```

The **mime string is not always a media type.** The table a vendor server keeps
falls through to the extension-derived tag: `hello.txt` answers `text/plain`
(byte for byte, `captures/real-413.bin`), while a file whose extension the table
does not know answers **`exttype/<ext>`** — a `.bin` file downloads with
`exttype/bin`, not `application/octet-stream`. It is one table with a derived
fallback; the §7 F-2 split between the two is in what the table holds, not in
what happens when it holds nothing.

`LIKELY` — **the table lives in `KDXServer.lexe` and it has two derived
prefixes, not one.** The binary carries some fifty fixed type strings
(`text/plain`, `image/png`, `archive/zip`, `font/ttf`, `folder/dropbox`, …)
beside **two** prefixes, `exttype/` and `mactype/` — the second a Mac
four-character file type, the same Mac pair a 415 upload carries at
`+0x4a`/`+0x4b`. So the fallback is plausibly ordered *table by extension, then
the Mac type code, then* `exttype/<ext>`, and on a Linux server, where no file
has a type code, only the first and last can ever fire. That ordering is a
`GUESS` read off a string table and fixes no offset; what it does settle is that
`exttype/` is not the only fallback and that a name with neither an extension
nor a type code has somewhere else to fall.

**What a name with no extension answers is still unobserved, and it is one run
away, not one experiment.** *Experiment:*
`captures/rust4/frame_dump.py` already prints the 413's mime line — fetch an
extensionless file from a stock vendor server and read it.

**A 413's mime and a 401's string 2 are not always the same string**, which an
earlier revision of this paragraph asserted in passing. Same vendor server, same
file, same run (`captures/rust3/EVIDENCE.txt` (1)): `readme.txt` answers
`text/plain` in its 413 and an **empty** string 2 in the 401, while
`mystery.qqq` answers `exttype/qqq` in both. The vendor client still shows
*text/plain* in its Type column for that empty listing entry, so it is deriving
the display itself rather than being told. They agree only on the derived
fallback, which is the case §6.3 was measured on; the empty-when-known case
belongs to §6.3 and is left there.

The payload ends there and is **not** padded. The size is a full `u64be` at
+0x00; reading a `u32be` at +0x04 gives the same answer only while files stay
under 4 GiB. Earlier revisions put the string block "near the end" because our
own client finds it by scanning backwards from the last printable byte — a
heuristic that accepts almost any layout. The original client does not: it
hangs up mid-transfer on a reply of the wrong shape.

**Data — 414 Download File (D).** The file bytes are sent by a **separate bulk
sender** (`0x80868b4`, distinct from the normal frame builder `0x80863b4`), which
encrypts through the block cipher (`0x806565c`). The transfer state stored on the
connection holds `[conn+0x1a0] = 0x10000`, 64 KiB. That number is a **socket
write size** and not a frame size; it was read as a frame size for a long time,
and the correction is below.

`CONFIRMED` — **the transfer connection's key is handed to the client in Server
Info.** The transfer connection does NOT use the login password key. Instead, the
**first 32 bytes of the Server Info (105) payload are the transfer master key**:
`SHA1(password)[0:16] ‖ 16 random session bytes`, freshly generated by the server
per login. The client feeds those 32 bytes straight into the key schedule (§5.3)
to key its transfer connections. Established by dumping the server's per-connection
master key (`conn+0x4b4`) for both connections: the control connection's key is the
normal account key; the transfer connection's key equals Server-Info[0:32] byte
for byte, and running two downloads shows the last 16 bytes change per login
(so they are a transmitted session value, not derived). A clean-room client that
logs in, reads Server Info, and keys transfer connections with those 32 bytes
downloads files correctly against the live server (`impl/download_test.py`,
verified round-trip).

**Data channel — 414 (D).** After the 413 reply the file arrives as a 414 whose
**payload is the raw file bytes** (block-cipher ECB, padded to 16). The server
emits the frame header and the data bytes in separate writes, but they form one
frame on the stream. Verified: the 40-byte `hello.txt` decrypts to
`HELLO KDX DOWNLOAD TEST 1234567890ABCDEF`.

`CONFIRMED` — **a 414 carries the whole remaining file in a single frame,
however large. Any chunking happens at the socket and never at the frame.**
This is the rule this section already states as `CONFIRMED` for 417 in the
other direction, and it holds for the same reason: the receiver reads a data
frame's payload as a **raw stream** of the length the metadata reply already
announced, so a second data frame's header lands inside what the receiver is
treating as file bytes. The vendor server never chunks — its 414 run for a
200,003-byte file is **one frame of 200,003**, and for a 5,000,003-byte file
one frame of 5,000,003.

Measured against the **vendor client**, same client, same session and same file
in every row, with only the number of frames changed:

| File size | 414 data frames sent | Vendor client's verdict |
|---|---|---|
| 4,096 | 1 | *Finished*, md5 matches the source |
| 65,536 | 1 | *Finished*, md5 matches the source |
| 65,537 | 2 | **"Error. 0/64.0K"** |
| 200,003 | 4 | **"Error. 0/195.3K"**, then *"Received data that was invalid according to the protocol. (ID 4/116)"* |

Sending those same 200,003 bytes as one frame finishes: md5
`c1c720552b83d0728dcaa564c7986a2b`, matching the source. `4/116` is the client's
generic *received data that is not a protocol* complaint — the same code §8.1
records for a malformed accept — and it is what a desynchronised stream looks
like from the far end: the second frame's 16-byte header is swallowed as file
data, and nothing after it lands where the reader expects.

**The failure is size-dependent, and that is what made it invisible for so long:
every test file this project ever downloaded was 64 KiB or smaller, so it fitted
in a single chunk and the wrong rule and the right one produced the same bytes.
A passing download test proved nothing about the rule unless the file was larger
than the chunk.** Anyone testing this direction must fetch a file larger than
64 KiB: the fixtures this section names — the 40-byte `hello.txt`, the
1147-byte `server info/server_info.txt` — cannot exercise it at all.

**What the wrong rule rested on.** The bulk sender's transfer state holds
`[conn+0x1a0] = 0x10000` and earlier revisions of this section called that a
"64 KiB **block size**", inside a paragraph of otherwise `CONFIRMED` material,
and implementations read it as the size of a 414. It is the size of one *socket
write* — what the sender at `0x80868b4` loops over on its way to the socket
wrapper — and nothing ever observed tied it to a frame boundary. It agreed with
every experiment only because no experiment ever exceeded one write. Where this
document or a note under `analysis/` still carries 0x10000 as a frame or block
size under a confidence tag, **that tag is wrong**: it was a static reading of a
buffer size, never a measurement of a frame.

`CONFIRMED` — **a zero-length 414 ends the run, and the vendor server sends one
too.** Both passing rows above sent the one data frame and then an empty 414 and
the vendor client reported *Finished*; the 417 direction terminates the same way.
The half this section listed as unread — whether the vendor server emits one of
its own — has now been read off the socket, and it does: after the round16
padding of the data frame comes one more 16-byte header, a 414 of length 0, from
a stock `KDXServer.lexe` and from this tree's server alike, for a 34-byte file
and for a 200,003-byte one, plain and double-enciphered. Eight runs, four each
(`captures/rust5/wire-414.txt`, the `TRAILER` blocks).

`LIKELY` — **the vendor's trailer is a push and ours is a reply.** The two
servers frame that empty 414 differently:

| | field0 | counter |
|---|---|---|
| ours | the data frame's own reference, repeated | 1 |
| vendor | a **fresh server reference**, never the requester's | 0 |

So the vendor ends a transfer the way §7.6's 613 announces a post — an
unsolicited frame on the server's own numbering — where this tree ends it with a
third frame still claiming to be the same reply. The counter is `CONFIRMED`:
counter 0 in four vendor runs, two file sizes and both cipher modes. The *fresh
reference* half is `LIKELY` and deliberately no more, under the front matter's
rule: `field0` was printed in exactly two of those runs and both were the
34-byte file (`captures/rust5/wire-414-field0.txt`), which is one condition, not
two. *Experiment:* re-run `captures/rust5/wire_414.py` against the vendor on the
200,003-byte fixture — it prints `field0` for all three frames now — and while
there, check whether the reference advances between two transfers on one
session, which would show it is drawn from the same push counter as a 613.

Nothing measured depends on the difference: a reader stops at the byte count the
413 gave it and never looks at the trailer. The vendor **client** finished a
200,003-byte download from this tree's server byte for byte against our framing
of the trailer (`captures/rust5/oracle/`, verdict pass), and this tree's own
client took six sizes up to 104 MB from both servers with every md5 exact
(`captures/rust5/downloads.txt`). `OPEN` rather than repaired, for the same
reason as the type-1 length in §7.10: a wire change needs a better reason than
symmetry. One warning about the evidence — `captures/rust5/trailing-414.txt` is
an **empty artifact**, a header row and no data, left by a probe that did not
run. The measurement is in `wire-414.txt` and `wire-414-field0.txt`; the empty
file is named here so that nobody reads it as a negative result.

**Writing one huge frame without buffering it.** The frame length is known before
a byte of the file is read — it is the size the 413 has already reported — so a
sender builds the header from that size and then streams the body to the socket
in writes of whatever size suits it (0x10000 is the vendor's own choice). A 3 GB
file is one 3 GB frame on the wire and must not be one 3 GB buffer in memory. The
417 side records the same split under `impl/kdx/client.py`'s `SLICE`.

`CONFIRMED` — **what happens at 4 GiB: the vendor truncates the length field and
streams the file anyway.** A §3.1 frame length is a `u32be`, so a file of 4 GiB
or more has no single 414 that can describe it, and the one-frame rule leaves no
second frame to put the rest in. This paragraph used to say nothing was
recovered about how the vendor handles that and that a fragmentation rule nobody
had seen was still possible. It has now been run — a sparse 4,294,967,297-byte
file in a stock `KDXServer.lexe`'s own share, in a local container
(`captures/414-over-4gib-vendor-probe.log`):

```
413 payload +0x00   00000001 00000001   = 4,294,967,297, the TRUE size, u64be
414 header  LENGTH  1                   = size mod 2**32
+0x08 (the fragment counter)            unmoved: still the reply counter
then                                    65,536 further bytes off the socket,
                                        every cipher block identical, all zeros
                                        — the sparse file's own content
```

So there is **no fragmentation rule**: the length field is simply truncated into
its `u32be` and the run becomes a raw stream that only the 413's `u64be` size can
delimit. This is also the strongest evidence available on the question two
paragraphs up — whether the vendor *client* sizes a transfer from the 413 or from
the 414 — because a client sizing it from the 414 would stop after one byte, and
no download above 4 GiB could ever have completed. That is evidence, not a
measurement of the client.

Both of this project's servers **deliberately keep refusing** a file at or above
4 GiB, with a type-1 `1/20` before the 413 — the last frame that can still be
turned into a refusal — rather than copying the truncation. A length that
disagrees with the 413 by exactly 4 GiB is unreadable to any reader that believes
frame lengths, this project's own included, and a refusal is legible where a
silent 4 GiB disagreement is not.

Note in passing, measured off the same bytes: `impl/kdx/messages.py` reads the
413's size as a `u32be` at `+0x04` and so reads **1** from
`00000001 00000001`. The field is a `u64be` at `+0x00`. Every file this project
has fetched is under 4 GiB, where the two readings agree.

**The payload cap does not apply here.** A single 414 of 5,000,003 bytes is
larger than any cap sized for control messages (1 MiB in this project's own
reader). A transfer link is not a message link: in the data direction its frames
are bounded by the size the 413 announced and by nothing else, so both ends must
size their limit from that and not from the message default.

**Transfer opener specifics.** field20 is ignored by the server (see §4.1a; the
value `0x00000332` below is simply one that was observed), an empty login name,
and the session's own user id in the 8-byte field at 36 (the entry below).
Earlier revisions wrote *"byte 40 = `0x01`"* here, which is what that field
looks like for user 1 and for no other user. The download request header
(§ above) carries `0xFF*8` at bytes [8:16] to mean "whole file". No prior
control-connection registration is needed: a real client opens the transfer
socket cold, and the control link carries nothing between the file listing and
the transfer (`captures/up4-cli.log`, decrypted).

`CONFIRMED` — **the 8-byte field carries the session's own user id as a u32
big-endian at offset 37** — one zero byte, the id, then three bytes of padding:

```
+36  u8    0
+37  u32be user id          <- unaligned; the id is not on a 4-byte boundary
+41  u8[3] 0
```

The id is the u64be at Server Info (105) +0x20, checked against the connecting
client's own record in the user list (101). A transfer opener bearing id 0, or
another session's id, is refused.

**Every id below 256 hides this.** A one-byte id lands on offset 40 whether the
field is read as a big-endian u32 at 37 or a little-endian u32 at 40, and a
local server numbers its sessions 1, 2, 3…, so no local experiment can tell the
two apart. This document previously said little-endian at [40:44] on exactly
that evidence, and clients written to it failed against any server with more
than 255 past connections while working perfectly against a fresh one. Settled
by capturing the original client downloading from such a server
(`captures/realclient-cli.log`): its session was user 975 and its transfer
opener ends `00 00 00 03 cf 00 00 00`, where `0x3cf` = 975 straddles offsets
39–40.

`CONFIRMED` — **accept subtype `0x01` is a generic authentication failure.** The
same value comes back for a wrong password, an unknown login, a wrong transfer
key, and a wrong user id, so it identifies nothing beyond "refused".

`CONFIRMED` — with that encoding a clean-room client downloads from a public
server (`kdx.preterhuman.net`, session id 977): the 1147-byte
`server info/server_info.txt` arrives byte-for-byte identical to the copy the
original client fetched from the same folder minutes earlier.

#### Upload (415–418)

`CONFIRMED` — the mirror of download, on the same kind of transfer connection,
verified clean-room end to end (`impl/upload_test.py`: upload then download-back
round-trips byte-for-byte, and the file lands on the server's disk).

**Request — 415 Upload File.** A 0x4c-byte header, then four strings, then the
destination folder path (§7.3):

```
+0x04  u32be  file size
+0x18  u64be  created timestamp
+0x20  u64be  modified timestamp
+0x30  u32be  1
+0x46  u16be  byte length of the trailing path block
+0x48  u8     filename length
+0x49  u8     mime-type length
+0x4a  u8     type-string length      (Mac file type; may be 0)
+0x4b  u8     creator-string length   (Mac creator; may be 0)
+0x4c  filename, mime, type, creator, then the destination path
```

Needs upload permission (account flag `0x10` at `+0x45`; download uses `0x20`).

**Reply — 416 Upload File (R).** 24 bytes. The **resume point is the `u32be` at
+0x04** — how many bytes of this file the server already holds. Send the 417
data starting there.

`CONFIRMED` — an earlier revision put the resume point at [8:16]. Those bytes
are `0xFF..FF` *even when the server is holding a partial file*: they are the
same "whole range" marker the 412 header carries, not a length. Interrupting a
200000-byte upload mid-frame and asking again returns

```
00000000 00018000 ffffffff ffffffff 00000000 00000000
         ^^^^^^^^ 98304 bytes already stored
```

and sending 417 from offset 98304 completes the file byte-for-byte (verified by
downloading it back).

`CONFIRMED` — **serving uploads: what a server must actually do.** Verified by
having the original client upload a 1.4 MB file to `impl/kdxsrv`, which arrived
md5-identical. The 415 arrives on the transfer connection (§7.4), and the server
answers 416 with the resume point, reads 417 data frames until a **zero-length
417**, then answers **418**. The "one data frame" rule in the next paragraph is
a limit of the *original server's* reader, not of the protocol: the original
*client* sends many 417 frames for a large file, so a server must loop.

Keeping the partial file under a distinct name (`name.part`) until the
terminator arrives is what makes the resume point answerable on a later 415, and
keeps half-received files out of listings.

**Data — 417 Upload File (D).** The client sends the file bytes as 417 frame
payloads (block-cipher ECB); a 417 of length 0 ends the file.

`CONFIRMED` — **one 417 data frame of any size is accepted; a second one is
not.** The server takes a single frame carrying the whole file (verified at 1,
4 and 16 MB, each listing back at its exact size) but closes the connection on
the *second* 417 data frame, whatever its size. Tested by varying frame size and
file size independently: 32 KB in one frame succeeds, the same 32 KB split into
two frames fails, and 8 KB split in two fails as well — so it is the frame
**count**, not any byte limit.

`CONFIRMED` — **there is no continuation frame; one frame is the rule.** The
first 417 data frame must carry the entire remaining file, and a **zero-length
417 terminates** the upload (the server then answers 418). The server reads the
data frame's payload as a **raw stream**, so a second non-empty 417 is parsed as
a framed message over that stream and kills the connection — which is exactly
what "the second frame is refused" was. Read off transfer handler `0x08051dec`
and confirmed live (`impl/up417_probe.py`):

| Case | Result |
|---|---|
| whole file in one 417, then zero-length 417 | 418, file lands |
| whole file in one 417, terminator sent later | 418, file lands |
| same file split across two 417 frames | connection killed, `.prt` partial left |

`impl/` therefore sends each upload as one frame (`client.UPLOAD_CHUNK`), which
is the protocol's own rule rather than a workaround.

**Completion — 418 Upload File (C).** Server sends a length-0 418 to confirm.

`OPEN` — **two things a server has to decide about a 415 that nothing has
measured.** Both were reached by writing the serving half in `kdx-server` and
finding no recorded answer; both are now cheap, because `KDXServer.lexe` runs
natively on an x86-64 Linux host.

*What a vendor server demands to upload **over a file that is already there**.*
§7.8's folder table has a privilege named *Modify File Contents* (bit 17,
`LIKELY`), and it is the obvious candidate, but nothing has watched a vendor
server refuse or allow the case. It matters: with no such check an account that
holds only *Create Files* can destroy a file it may not delete, rename or even
read. `impl/kdxsrv` overwrites unconditionally; `kdx-server` requires
*Modify File Contents* and says at the code that the reading is its own.
*Experiment:* a stock server, a `Uploads [UL]` holding a file, and a class
carrying *Create Files* with and without *Modify File Contents* — upload the
same name each way and read the reply.

*What a vendor server does with an upload that **terminates at the wrong
length**.* The zero-length 417 means "that was all of it", so at that point
what arrived either is or is not the size the 415 declared. `impl/kdxsrv`
renames whatever it received into place, which publishes a truncated file that
looks whole; `kdx-server` refuses and keeps the partial, which also leaves the
transfer resumable. *Experiment:* send a 415 declaring *n*, a 417 carrying
*n/2*, then the terminator, and list the folder.


`CONFIRMED` — **the transfer opener carries the client's own user id and not a
constant**, on the upload side exactly as on the download side. The id is the
`u64be` at `+0x20` of Server Info (105), the same message that carries the
transfer key; the field it goes in is the one settled above — a `u32be` at
offset **37**.

It was recorded as a constant because every transfer ever tested was made by
the **first** session on a freshly started server, whose user id is 1. Any later
session sends its own id — 3, 5, 7 — and a hard-coded 1 is refused at the
transfer handshake with accept subtype `0x01`, which reads exactly like a wrong
key. Symptom on a busy public server: downloads never work, because a guest is
never user 1.

Verified live: four concurrent sessions (ids 1, 3, 5, 7) each upload and
download successfully; before the fix only the id-1 session could transfer at
all, and closing it did not help the others.

**This entry used to give the offset itself, as a `u32le` at bytes 40–43, under
a `CONFIRMED` tag — and it contradicted the `CONFIRMED` entry in the download
half of this same section.** Both cannot be right, and the big-endian-at-37 one is the measured
one: it was read off the original client downloading from a server where the
session was user 975, `00 00 00 03 cf 00 00 00`
(`captures/realclient-cli.log`), while the little-endian one was never read off
anything but a local server's first few sessions. Every id below 256 lands its
one significant byte on offset 40 under either reading, so the two agree on
every id a fresh local server hands out and diverge only on the busy server this
paragraph is about. `impl/kdx/handshake.py` writes the big-endian form.
Recorded rather than quietly deleted because a section holding two `CONFIRMED`
answers to one question is worse than a section holding none: it makes the wrong
one look measured.

### 7.5 Accounts

`CONFIRMED` — **the whole account surface in one table.** Read operations were
first verified live with the clean-room client (`impl/acct2.py`); the write
operations, their refusals and their framing were measured against a stock
`KDXServer.lexe` 1.620 rebuilt from its own first-run setup for each probe, and
against the vendor's own 1.620 client (`captures/accounts/EVIDENCE.txt` indexes
the runs, which the subsections below cite by name).

| Request | Payload | Answer on success | Privilege |
|---|---|---|---|
| 502 Get Account Class | `u8` class id | 503 Account Class Info — reply | byte 6 `0x20` |
| 504 Set Account Class | the 503 header + name + second string | type-1 `0/0` — reply | byte 6 `0x08` |
| 505 Get Account Class List | empty | 506 Account Class List — reply | byte 9 `0x40`, below |
| 507 Create Account | the account record | type-1 `0/0` — reply, **and nothing pushed to anybody** | byte 6 `0x10` |
| 508 Delete Account | the raw login | **515 Account Deleted — pushed to the caller, and no type-1 at all** | byte 6 `0x08` |
| 509 Get Account | the raw login | 510 Account Info — reply | byte 6 `0x20` |
| 511 Set Account | the record + a trailing login | type-1 `0/0` — reply; a **class** change also pushes 102 to everyone | byte 6 `0x08` |
| 512 Get Account List | empty (a payload is ignored) | 513 Account List — reply | byte 6 `0x20` |
| 550 Change Own Password | the new master key (§4.4) | 551 Done — reply | byte 6 `0x04` |
| *(none)* | | **514 Account Changed — never observed**, below | |

Every refusal in this section is a 24-byte type-1 (§7.10), and only four minor
codes appear: `1/2` the request or a field in it is invalid, `1/12` the thing
named does not exist (an account here, a class for 502, a newsgroup in §7.6),
`1/13` that login is already taken, `1/20` access denied. All but one have
sixteen **zero** bytes after the opcode; the exception is under *Open questions*
below and is the first non-zero tail this document has seen.

##### Which bit gates what, measured rather than named

`CONFIRMED` — the two `OPEN`s above, and five more gates outside this section,
were settled by sweep against a stock 1.620 server
(`captures/accounts/p12-seven.txt`, `p13-sevenbits.txt`, `p13b-bytes7-10.txt`,
`p14-five.txt`). One account per **byte** of the bitmap, that byte `0xff` and
the rest zero plus *Can Login*, asked every request; then one account per **bit**
of whichever byte answered. Reading a gate off a bit's name would have got two
of these wrong.

| Request | Gate | This document's name for it |
|---|---|---|
| 502 Get Account Class | byte 6 `0x20` | *Can View Accounts* |
| 504 Set Account Class | byte 6 `0x08` | *Can Modify Accounts* |
| 802 Get Process List | byte 10 `0x80` | *Can View Processes* |
| 450 Generate Catalog | byte 7 `0x04` | *Can Modify Server Settings* |
| 1106 Get Folder Access List | byte 3 `0x10` | **unnamed — see below** |
| 140 / 141 / 142 Connection Monitor | byte 5 `0x80` | *Can Get User Info* |

Two of those are worth stating as surprises. **450 Generate Catalog is gated on
the bit this document calls *Can Modify Server Settings***, which is also what
the static note "the request needs the *file search* privilege (bit `0x04` at
`conn+0x4b`)" describes if the bitmap begins at `conn+0x44` — two readings from
opposite directions landing on the same bit. And **1106 sits behind byte 3 bit
`0x10`**, whose only named neighbours in that byte are *Join Chat* and *Send
Chat*; nothing about the surrounding names would have suggested a folder-access
bit lives there. The stock class bitmaps agree independently: byte 3 is `0x5b`
in Administrator, which sets `0x10`, and `0x03` in User and Guest, which do not.

`OPEN` — **the vendor's own caption for byte 3 `0x10`.** It gates 1106 and the
stock Administrator class carries it; the account editor's row label is
unrecovered. *Experiment:* open the vendor client's Account Class editor on a
custom class, tick one row at a time, and dump the 504 each tick produces.

`LIKELY` — **byte 0 `0x80` (*Protected Account*) passes every gate above.** An
account holding only that bit and *Can Login* got a 503, an 803, a 451, a 1107
and a 143, and renamed a class with a 504. That is seven requests under one
condition, so it is recorded and **not** implemented as a blanket "this bit
grants everything" — the failure mode of guessing wrong here is silent privilege
escalation, and §1's rule applies with more force, not less, when the stakes are
that shape. *Experiment:* the same account against the file, chat and news
gates, which share nothing with the seven above; if it passes those too, the bit
is an administrator flag and not a passive one, and this document's name for it
is wrong.


`CONFIRMED` — **the account-class privilege bitmap is 16 bytes, and 38 of its
bits are now identified** — 18 corroborated both ways in the vendor's class
editor, 9 by what a real server then permits, and 11 whose bit is certain and
whose label follows from the editor's row order. (The count in this sentence read
*24* for several revisions after rows were added below it; it is a count of the
table and nothing rests on it.) The editor was read twice over, in opposite
directions: ticking one box and reading the bit from the 504 it sends, and
setting a known bitmap server-side and photographing which boxes the client
ticks. The second direction is what validates the first.

| privilege (as the editor labels it) | byte | bit | |
|---|---|---|---|
| Can Download Files/Folders | 1 | `0x20` | C |
| Can Upload Files/Folders | 1 | `0x10` | C |
| Can Create Aliases | 1 | `0x01` | C |
| Can Empty Trash | 1 | `0x04` | C |
| Can Move Files/Folders | 2 | `0x80` | C |
| Can Rename Files/Folders | 2 | `0x40` | C |
| Can Delete Files/Folders | 2 | `0x20` | C |
| Can Join Chat | 3 | `0x02` | C |
| Can Send Chat | 3 | `0x01` | C |
| Can Send Messages | 4 | `0x80` | C |
| Can Create Private Chat | 4 | `0x20` | L |
| Can Set Chat Topic | 4 | `0x10` | L |
| Join Chat On Connect | 4 | `0x08` | L |
| Can View News | 8 | `0x02` | C |
| Can Post News | 8 | `0x01` | L |
| Can Delete News Messages | 9 | `0x80` | L |
| Can Login | 0 | `0x08` | C |
| Can Use Any Name | 7 | `0x08` | C |
| Color Overrides Class | 0 | `0x10` | L |
| Can Modify Server Settings | 7 | `0x04` | L |
| Don't Show Greeting | 7 | `0x02` | L |
| Can View Server History | 7 | `0x01` | L |
| Can Shutdown Server | 8 | `0x80` | L |
| Can Disable Encryption | 8 | `0x40` | L |
| Can View Processes | 10 | `0x80` | C |
| Can Terminate Processes | 10 | `0x40` | C |
| Can Launch Programs | 10 | `0x20` | C |
| Can View Display | 8 | `0x20` | C |
| Can Control Display | 8 | `0x10` | C |
| Can Get User Info | 5 | `0x80` | **B** |
| Can Disconnect Users | 5 | `0x40` | **B** |
| Cannot Be Disconnected | 5 | `0x20` | **B** |
| Protected Account | 0 | `0x80` | **B** |
| Can View Accounts | 6 | `0x20` | **B** |
| Can Create Accounts | 6 | `0x10` | **B** |
| Can Modify Accounts | 6 | `0x08` | **B** |
| Can Change Own Password | 6 | `0x04` | **B** |
| *unlabelled — see below* | 6 | `0x02` | **B** |

`C` = corroborated both ways in the editor. `B` = **confirmed by behaviour**:
see below. `L` = the bit is certain, the label follows from the section's row
order.

The last row is not a label at all: byte 6 `0x02` is a bit the vendor server acts
on that this table did not know about, found by measuring rather than by reading
(see *Which bit gates which opcode*). Every bit above it was found in the editor
first; it is the only one found the other way round, and it is a reminder that
the editor's list is what the editor exposes and not what the server enforces.

`CONFIRMED` — **a bit can be identified without the editor at all, by what a
real server then permits.** An account carries **two** 16-byte bitmaps — values
and an override mask, *The two bitmaps* below — so creating one with a single bit
set **in both slots** (plus *Can Login*, or it cannot connect), logging in as it
and asking the server to do things names the bit by the operation it gates. A
probe that writes the bit into the value slot alone measures nothing at all: the
mask is what decides, and a zero mask inherits the class. That is a better oracle for an implementation than reading
labels: it says what to enforce, not what to call it. `probes/bitprobe.py`.

The two methods **agree where they overlap**, which is the useful part. A GUI
pass had produced byte 6 `0x10`/`0x08`/`0x04` for Create Accounts / Modify
Accounts / Change Own Password but could not be photographed before the harness
died, so it was not recorded. The behavioural sweep then confirmed the first two
independently — which is what makes the third credible. The third is now
measured too, in both directions: see *Which bit gates which opcode* below.

Two cautions from doing it:

- **The vendor server degrades under account churn.** After a few dozen
  create/delete/modify cycles it stops accepting logins entirely — the TCP
  connection is accepted and closed before the challenge. Rebuild it between
  sweeps; do not read "could not log in" as a result. `LIKELY` — part of this is
  the **concurrent-session cap** below: a sweep that leaves sessions open
  produces exactly this signature and recovers when they are closed, not when
  the server is rebuilt. Both remedies were applied together every time, so
  neither has been isolated.
- A round in which the subject changes its **own** password locks every later
  round out, and one left-over created account reads as "this bit allows
  creating accounts" for every bit after it. Both produced convincing nonsense
  before they were noticed.

`OPEN` — byte 9 bit `0x40` permits reading the account-class list (505) and
nothing else tried. No editor row obviously corresponds to it.

**Two earlier entries here were wrong and are corrected.** Byte 4 bit `0x08` is
*Join Chat On Connect*, not "Can Send Messages"; byte 4 bit `0x80` is *Can Send
Messages*, not "Can Broadcast Messages". The first pass scrolled the list and
counted rows against a screenshot taken in a *different* scroll state — and the
editor's list **keeps its scroll position between opens**, so "scroll down N"
is not a fixed place. The stock Guest class settles it independently: its
bitmap has byte 4 bit `0x80` set and the editor ticks *Can Send Messages*.

`CONFIRMED` — the check that caught it, and the one to repeat: the stock Guest
bitmap `28 30 00 03 80 00 00 08 02 …` must tick exactly eight boxes — Download,
Upload, Join Chat, Send Chat, Send Messages, View News, Login, Use Any Name —
and it does (`captures/class-editor-top.png`, `class-editor-bottom.png`).
`impl/tests/test_privileges.py` asserts it, and that Guest ⊂ User ⊂
Administrator.

**Method that works**, since two others did not: enlarge the editor with
`xdotool windowsize` until the whole list is visible and do not scroll at all.
Relative scrolling is unreliable (retained position), and `windowkill` on an
editor destroys its parent window and eventually leaves the client running with
no windows at all.

**The way to position the list**, after three attempts that were not
reproducible: scroll **hard to the bottom** and then up by N notches. The list
keeps its scroll position between opens, so "scroll down by N" lands somewhere
different every time; the bottom is an anchor, and up-from-the-anchor repeats.
Tick the rows top to bottom, then photograph — the boxes ticked, in order, pair
with the bits that appeared, in order, which is what makes the pairing safe
rather than assumed.

**A control saved this from being nonsense.** The first disconnect sweep judged
success by pumping the victim's socket and watching it raise, and reported
"refused" for *every* bit — including, when checked, for an administrator, who
may certainly disconnect anyone. Pumping a cut connection simply returns
nothing. The signal that works is the **104 User Departed** the *observer*
receives. Run a known-permitted actor through any such harness before believing
a negative result from it.

`CONFIRMED` — the **passive** privileges, which describe what may be done *to*
an account, were found by having a second actor try it:

- **Cannot Be Disconnected** (byte 5 `0x20`) resists a kick from an ordinary
  administrator holding *Can Disconnect Users* — but **not** from the built-in
  owner account, which is why a sweep using the owner as the actor found nothing
  in any of the sixteen bytes.
- **Protected Account** (byte 0 `0x80`) cannot be deleted **even by the owner**,
  and also resists a kick from anyone else. It does **not** block a 511, so an
  ordinary administrator can clear the bit and then delete the account (508
  below) — the protection is one 511 deep. There is a second, unlabelled bit that
  blocks both, and the built-in owner carries it: byte 6 `0x02`, below.

`RESOLVED` — **the ban mechanism**, in §7.10 with 150 Disconnect User. It is a
duration in seconds at payload +0x08, it bans the target's **IP address**, and
`127.0.0.1` is exempt in the server by a hard-coded comparison — which is why
every earlier attempt, all of them over loopback, saw the target kicked and
straight back in. **Can Ban Users itself is still `OPEN`**: the bit that looks
like it (byte 5, `0x10`) turns out not to gate anything, and an account holding
every other bit bans regardless.

**Two results in this area were false positives, and both looked convincing.**
Setting +0x11 appeared to ban once; giving the actor all of byte 9 appeared to
ban once. Neither survived repetition — three or four repeats each, all
negative. The check was "can the target reconnect 1.2 s after being kicked", and
a server briefly refusing while it tears the old connection down reads exactly
like a ban. Both were the wrong *shape* of evidence, and the fix was not more
repetition but a better claim: a five-second ban must refuse at +2 s and admit
at +8 s, which no teardown delay imitates. **Repeat any positive here before
believing it**; the builder in `impl/` was changed on the strength of one of
these and had to be changed back.

`CONFIRMED` — **a real server's stock class bitmaps** (`captures/real-506.bin`),
worth copying so an operator's first edit starts where it would on a real server:

```
Administrator  28 31 e8 5b f4 d0 3c 0d c3 e0 80 00 00 00 00 00
User           28 30 00 03 f0 c0 04 08 03 20 00 00 00 00 00 00
Guest          28 30 00 03 80 00 00 08 02 00 00 00 00 00 00 00
```

Note byte 0 is `0x28` in all three and byte 1's low nibble is `0` or `1`, so not
every bit is a privilege the editor exposes. Guest can download and upload by
default (`0x30` = both bits).

`CONFIRMED` — **503 Account Class Info** is a single class record with its own
layout, 8 bytes longer than a 506 list record: the 16-byte permission bitmap at
+0x00, a timestamp at +0x10, a u8 class id at +0x30, then **two** u8 string
lengths — the name at +0x34 and a second string at +0x36 — with both bodies
concatenated from +0x38 and the record padded to a 4-byte boundary, i.e.
`round4(0x38 + name_len + second_len)`. The 506 list record keeps its u8 length
at +0x2c and name at +0x30.

`CONFIRMED` — **the second string is the login that last modified the class.**
It is empty on every class of a fresh server, which is why a one-string reading
fits four of the five captures and under-measures the fifth
(`acct-503-renamed.bin`: 64 bytes, not the 56 a name-only record would be). It
read `admin` after admin's edit, and repeating the same edit from a second
account changed it to that account's login.

`CONFIRMED` — **510 Account Info carries four strings, not two**: the login
(`u8` at +0x7a), the real name (+0x7b), **comments** (+0x7c) and a trailing login
(+0x7d), bodies from +0x80, record padded to 4. `round4(0x80 + login + real)`
falls 4–8 bytes short of every captured record — exactly the length of the
strings that follow. This entry read the count as *three* and `+0x7c` as a
never-used slot, which every capture then in hand supported for a dull reason:
the vendor client leaves its *Comments* box empty unless you type in it.

The same entry tagged the trailing string `LIKELY the account's creator` and
named the experiment that would settle it — *modifying an account from a second
admin*. That experiment was run and the answer is the other one: it is the
account's **last modifier**, and the editor labels it *Last Modified By*. See
*The account record* below. The request side uses the same slot for something
else again: `build_set_account` writes there the login of the account being
modified.

`CONFIRMED` — **a 506 record carries the class id at `+0x28`**, and it is not
merely the index. This section recorded the id as *"the index into the class
list"*, which agrees on every stock server because the twelve classes come back
in order — the same shape as §1's recurring failure, where a fixture holds a
field constant and a variable looks like a constant.
`captures/acct-506-fresh.bin` carries **0 through 11** at `+0x28` across its
twelve records. `+0x29` and `+0x2b` are `0xff` on classes 0 and 1 respectively
and 0 elsewhere; what they mean is `OPEN`.

The two readings agreeing still matters, and is worth keeping: the class id is
how §7.6's newsgroup masks and §7.8's folder masks number their slots, so all
three line up with no translation.

`CONFIRMED` — **the vendor pads records with whatever was in its buffer, not
with zeros.** `captures/acct-503-c0.bin` ends `40`, `acct-510-eve.bin` ends
`c3 61 bb`, and `mon-143.bin` pads with `2211` and `11`. Nothing reads those
bytes, so an implementation should pad with zeros and a test should compare the
meaningful record and its **length** rather than demanding byte-equality —
which would be asserting that a port reproduces an artefact.

`OPEN` — **no captured 510 can say anything about the override mask.** Both
committed ones (`acct-510-eve.bin`, `acct-510-zo.bin`) are accounts whose two
16-byte bitmaps are entirely zero, so a parser that read the mask from the wrong
offset, or not at all, is indistinguishable from a correct one against them —
and the defect that field exists to prevent (unticked privileges revoked outright
rather than inherited, which is how a Guest-class account loses chat) would be
invisible. *Experiment:* create an account in the vendor's editor with one
privilege ticked and one untouched, and capture its 510.

`CONFIRMED` — the string lengths in the account records (507/510/511/513) are
genuine **u8** fields, settled by pushing them past 255: a 300-char login sent
as a u16be at +0x7a came back in the 513 list as login `"L"` plus real name
`"xLx…"` (the server read two u8 lengths), and a 300-char login declared as u8
(44 = 300 & 0xff) stored exactly 44 chars. The same holds for the 1100 Folder
Access record: a size-consistent u16be description was refused while the u8
form stored 44 chars. The **reply** side is wider: 1104/1107 carry the
description length as u16be and round-trip a 255-char description exactly.

Routing note: the account opcodes split across the main router (§7) and a second
dispatcher at `0x08050540` (Create Account 507 → `0x8055928`, Get Account 509 →
`0x8055e98`), the same pattern as file transfers.

**506 Account Class List** — `u32be` count, then per class a **0x30-byte fixed
record** (a 16-byte permission bitmap at +0x00, a timestamp, flags) with a `u8`
name length at +0x2c and the class name at +0x30, 4-byte padded. The class id is
the record index. Fresh server has 12: Administrator (0), User (1), Guest (2),
and Custom Class 1–9 (3–11).

#### Framing: which answers are replies and which are pushes

`CONFIRMED` — every account opcode below was measured on a link whose **header**
was kept, because the whole reply/push distinction lives there and not in the
payload. §8.1 states the rule; this round exercised it on eight opcodes at once
and adds one fact to it:

- a **reply** echoes the request's `field0` and sets the header counter to **1**;
- a **push** carries the server's own reference with counter **0**, and that
  reference is a **per-session counter that advances by one per push and is not
  advanced by replies**. Four deletes down one link produced `0x1adc190d`, `0e`,
  `0f`, `10`; every other session in these runs pushed from its own unrelated
  base (`0x888e7398`, `0x6bfc05f7`, `0xc521ea54`, …).

That refines §3.3, which reads `field0` as a **per-frame** sequence number from
two consecutive frames of one session: replies do not advance it, so the two
frames it measured must both have been pushes. It also weakens §3.3's *fragment
index initialised to 1* reading of the counter at `0x08`, since every push
measured here carries **0** there.

The vendor client sends its requests with counter 0 and its own increasing
`field0`, which is what this tree's clients do
(`captures/accounts/p6-cli-decoded.txt`).

This matters more here than anywhere else in the document, because **508 Delete
Account is answered by a push and by no type-1 at all** — a client that waits
for an ack waits forever, and a client that files the 515 as an unsolicited event
never matches it to its own request. It is the second type after 107 Server
Greeting (§7.10) where the answer to a request is push-framed, and unlike 107 it
is the *only* answer.

#### The account record — the 507 request, the 510 reply, the 511 request

`CONFIRMED` — one **0x80-byte fixed part** followed by **four** `u8`-length
strings, the same shape in all three directions. The offsets were re-read this
round against the vendor's own account editor, whose field labels are the
record's own documentation (`captures/accounts/p6-08-row-click.png`):

| Offset | Type | Field | Editor label |
|---|---|---|---|
| `+0x00` | 16 bytes | privilege **values** | the privilege list |
| `+0x10` | 16 bytes | privilege **override mask** | (the same list) |
| `+0x20` | 32 bytes | master key = `master_key(password)` (§4.4) | *Password* / *Empty Password* |
| `+0x40` | `u64be` | created — the server sets it; a 511 preserves it | *Created* |
| `+0x48` | `u64be` | modified — the server sets it on every 511 | *Modified* |
| `+0x50` | `u64be` | last login, 0 until the account first logs in | *Last Login* (shown `-` when 0) |
| `+0x58`…`+0x75` | | zero in every capture | |
| `+0x76` | `u8` | **account class id** | *Account Class* popup |
| `+0x77`…`+0x79` | | zero | |
| `+0x7a` | `u8` | login length | *Login* |
| `+0x7b` | `u8` | real-name length | *Name* |
| `+0x7c` | `u8` | **comments** length | *Comments* |
| `+0x7d` | `u8` | trailing-login length | *Last Modified By* |
| `+0x7e`, `+0x7f` | | zero | |
| `+0x80` | | login, real name, comments, trailing login — in that order | |

`CONFIRMED` — the record's length is `round4(0x80 + Σ the four lengths)`, exact
on every 510 measured (`p1d-getbitmaps.txt`: 148 for 5+13+0+0, 152 for 6+12+0+5,
140 for 5+5+0+0, 160 for 9+16+0+5).

The same layout is the server's **in-memory account object**, dumped as Get
Account List iterates accounts (`tools/frida/acctdump.gdb`), which is why the
507 handler `0x8055928` can copy request→struct at matching offsets; the
validator `0x8053a88` requires at least `0x80` bytes plus the string lengths,
which is one of the `1/2` refusals listed under 507 below. Static and live agree
on every offset in the table, and where this round *changed* an entry it changed
what a field **means**, never where it sits.

`CONFIRMED` — **strings are read strictly by their declared lengths.** Junk after
the last string is ignored and the request still succeeds; a declared length
longer than the payload is refused `1/2`; a record one byte short of `0x80` is
refused `1/2`; a full `0x80` record with no strings at all is refused `1/2`
(`p1e-tail.txt`). The 4-byte padding on a *reply* record is **not** zeroed — it
is whatever was in the server's buffer, and one capture ends `…admin` `6e 0d 0a`.
A reader that trusts the padding to be zero will eventually read a name with
rubbish on the end.

**Three things this section previously said about the record were wrong.** All
three are the failure §1 is about — a value read from captures that shared one
condition:

- *"`+0x10` 16 bytes permission bitmap (second copy)"*. It is not a copy; it is
  the **override mask** (next subsection). Every capture this tree had ever taken
  wrote the same sixteen bytes into both slots, which makes a mask and a copy
  produce identical bytes. The condition never varied was **the pair**: nobody
  had ever sent two *different* bitmaps. It is also the reason the built-in
  `admin` looked like an account with almost no privileges, and the reason
  `cls0empty` — an all-zero record — could still administer a server.
- *"The one non-obvious field is **byte 0x76 = 0x02** (an account-type flag)"*.
  `+0x76` is the **account class id**. The condition never varied was **the
  class**: every account in every earlier capture was class 2, and the class id 2
  and a constant flag `0x02` are the same byte. Varying it moves it —
  `p1-create.txt` stores `0x00`, `0x01`, `0x0b` and refuses `0x0c` and `0xff`
  with `1/2`, and `p1d-getbitmaps.txt` reads them back.
- *"`+0x7d` … `LIKELY` the account's creator"*. It is **who last wrote the
  record**. The condition never varied was **the writer**: every capture had one
  administrator, so creator and last modifier were the same login. `admin2`
  editing an account `admin` had created changed the string to `admin2`
  (`p4-set.txt` 4c), and the editor labels the field *Last Modified By*.

The field's meaning therefore depends on the direction:

| Direction | `+0x7d` string |
|---|---|
| 507 request | the vendor client sends length **0**; the server stores the actor's login |
| 511 request | the login of the account **to modify** — mandatory, see 511 below |
| 510 reply | the login that last wrote the record (create counts as the first write) |

`+0x7c` was written down as a *"type-string length (0)"* on the strength of its
being zero in every capture; it is the editor's **Comments** box. It round-trips
— a 507 declaring `0x7c = 3` with `typ` appended comes back from a 509 with
`+0x7c = 3` and `typ` between the real name and the trailing login
(`p1e-tail.txt`).

#### The two bitmaps: values and override mask

`CONFIRMED` — **`+0x00` holds privilege *values* and `+0x10` holds an *override
mask*; effective access is**

```
effective = (class_bitmap & ~mask) | (value & mask)
```

so a **zero mask bit inherits the class** and a set mask bit takes the value
verbatim, in *both* directions. Measured with twelve accounts across two runs,
differing in one thing at a time — which slot carries the bit, which bit it is,
and whether the class already grants it. All twelve are class 2 (Guest), which
grants *Can Join Chat* and *Can View News* and does **not** grant *Can View
Accounts* (`p8-override.txt`, `p9-odds.txt` §2c):

| slot `+0x00` (value) | slot `+0x10` (mask) | effective | measured |
|---|---|---|---|
| — | — | inherit the class | 512 `1/20`, 605 **606** |
| *View Accounts* | — | inherit — a value with no mask bit does nothing | 512 `1/20` |
| — | *View Accounts* | denied — masked to the value, which is 0 | 512 `1/20` |
| *View Accounts* | *View Accounts* | granted | 512 **513** |
| *Join Chat* | *Join Chat* | granted, though the class grants it anyway | 513 flags `1` |
| — | *View News* | **revoked from a class that grants it** | 605 **`1/20`** |
| *View News* | *View News* | granted explicitly | 605 **606** |
| *View Accounts* | *View Accounts* + *Join Chat* | one granted **and** one revoked | 512 **513**, 202 `1/20` |

The revoking rows are the half a "second copy" reading cannot produce at all, and
they were read twice because the first oracle was a poor one. That run tried 202
Join Chat with a payload the server disliked: every allowed account was refused
`1/2` and exactly the two accounts whose mask revoked *Can Join Chat* were
refused `1/20`. The split lines up perfectly with the mask reading — but a run in
which *every* answer is a refusal is a bad place to read a privilege verdict, and
it was recorded as inconclusive. 605 Get Newsgroup List settles it with no
payload at all: it answers 606 or `1/20` and nothing else, and a revoked account
gets `1/20` where a control in the same class gets 606. *Prefer an oracle whose
permitted answer is a success*, and run a known-permitted control through any
privilege harness before believing a negative — as this section's disconnect
sweep already says.

`LIKELY` — the **513 flags dword is that fact projected for the account list**:
bit `0x1` set when the record grants something (`mask & value != 0`), bit `0x2`
set when it revokes something (`mask & ~value != 0`), giving the vendor's
`+` / `−` / `+/−` indicator in the *Account Class* column of its Accounts window
(`p6-05-accounts-window.png` shows `+ Administrator` and `+ Guest` beside a bare
`Guest`). `CONFIRMED` within that: the indicator is computed **from the two
bitmaps alone and not from a diff against the class** — an account whose mask and
value both name a privilege the class already grants still reads `1`.

Two reasons the whole thing is `LIKELY` and not `CONFIRMED`, both worth saying
out loud: every mask tried held one or two bits and every account was class 2 or
class 0; and only the values **0 and 1** have been seen *rendered* — the window
in `p6-05` shows a bare `Guest` and a `+ Guest` and nothing else. 2 and 3 were
produced by construction and read back out of a 513, so the values are measured
but the glyphs `−` and `+/−` are inferred from the shape of 1. *Experiment:* make
one account per quadrant with a mask spanning several bytes, in three different
classes, open the vendor's Accounts window on them and photograph the column.

#### The master key field, and the mask that destroys a password

`CONFIRMED` — the field really is `master_key(password)` as §4.4 defines it: a
stock server's `admin` stores `master_key("adminpass")` and its `guest` stores
`master_key("")`, read out of the server's own account object.

`CONFIRMED` — a **510 never returns the stored key.** It returns `01` followed by
31 zero bytes when the account has a password, and 32 zero bytes when the stored
key is `master_key("")` — compared against a known `master_key` of the account's
real password, which it does not equal (`p3-read.txt` §2, `p11-password.txt`).
So the only thing a 510 tells a client about the password is *whether it is
empty*, which is exactly what the editor's *Empty Password* tick box needs.

`CONFIRMED` — **what the 32 bytes mean in a request**, all four values measured
in both opcodes and checked by trying to log in afterwards (`p11-password.txt`):

| bytes at `+0x20` | in a 511 | in a 507 |
|---|---|---|
| 32 zeros | password **unchanged** | account created that **nothing authenticates** |
| `master_key(pw)` | password becomes `pw` | password is `pw` |
| `master_key("")` | password becomes empty — `""` authenticates | empty-password account |
| `01` + 31 zeros (the 510 mask) | password **destroyed** — nothing authenticates | same |

**Echoing a 510 straight back into a 511 destroys the account's password.** It is
the obvious way to write a get/modify/set editor and it is silently wrong:
measured twice, once through the record builder and once as an explicit matrix,
the account afterwards authenticates with neither its old password nor the empty
one (`p4-set.txt` 2a, `p11-password.txt` §2).

The vendor client does not do it. Its editor, saved with the password field
untouched, sends **32 zero bytes** — the *unchanged* value — and the account
keeps its password (`p6-cli-decoded.txt`, a 150-byte 511 whose `+0x20`…`+0x3f`
are zero). There is no "unchanged" in a 507, which is why the editor's *Empty
Password* box exists: a create must send either `master_key(pw)` or
`master_key("")`, and sending zeros makes an account that can never log in.

This corrects the sentence that stood here: *"The master key is re-derived from
the supplied password, so a caller must pass the password (510 does not expose
it)."* The first half is right about `master_key(pw)`; the conclusion is wrong,
and an implementer who believed it would refuse to let an administrator rename
an account without knowing its password. Zeros are how the vendor edits
everything else about an account.

#### 507 Create Account

`CONFIRMED` — request = the 0x80-byte record plus its strings; the reply is a
**type-1 and nothing else** — nothing is pushed to anybody, including other
administrators, a session that had already asked 512, and the vendor client with
its Accounts window open (`p1-create.txt`, `p7-514hunt.txt`).

| Condition | Answer |
|---|---|
| success | type-1 REPLY, 8 bytes, `00 00 00 00 00 00 01 fb` (`0/0`, opcode 507) |
| duplicate login | `1/13`, 24 bytes |
| empty login, login ≥ 64 bytes, tab/LF/CR in the login, leading or trailing space, class id ≥ 12, record short of `0x80`, empty payload, a declared string length past the payload | `1/2`, 24 bytes |
| caller lacks *Can Create Accounts* (byte 6 `0x10`) | `1/20`, 24 bytes |

`CONFIRMED` — a wire 507 creates a **fully login-able account**: this tree's
clients create one clean-room and then log in as it (`impl/accounts_demo.py`,
`impl/acct_crud.py` round-trips create → get → rename → delete). The record's own
bitmaps may be all zero — that is not "no privileges", it is *inherit the class*
(above), which is also what the vendor client sends.

An earlier belief that wire-created accounts could not log in was a **client bug,
not a server one**: the clean-room login opener padded every name to a fixed 8
bytes, which only matches 5–8-character account names (§4.1a). Short names like
`bob` were mismatched and fell back to another account. Fixed — and worth
remembering here, because 507 will happily create the 1- and 2-character logins
that opener cannot express.

`CONFIRMED` — **login validation, one axis at a time** (`p1b-bounds.txt`):

- **1 to 63 bytes are accepted; 64 and above are refused `1/2`**; empty is
  refused. Note the cross-check with §4.1a: a 1-, 2- or ≥32-character login can
  be *created* and can never *authenticate*, because the login opener has its own
  3–31 limit. Creating one is a way to make an account nobody can use.
- Exactly **three illegal characters: tab, LF and CR**. NUL, `:`, `/`, `\`, DEL,
  `0x80`–`0xff` and an interior space are all accepted and stored verbatim — 44
  characters were tried one at a time in an otherwise legal login.
- A **leading or trailing space is refused** `1/2` though an interior one is not.
- **Uniqueness is case-sensitive**: `BO` was created alongside `bo`, and both
  appear in the 513.
- Real names of 0 to 255 bytes are all accepted, and the odd characters that are
  illegal in a login are legal in a real name.

#### 508 Delete Account, and **515 Account Deleted**

`CONFIRMED` — request = the raw login, no length prefix. **A successful delete is
answered by a pushed 515 and by no type-1 at all** — this is the only account
opcode whose success is not a type-1, and it is what the opcode table's *515
Account Deleted* is:

```
[the deleting session]  type=515  field0=0x1adc1910  counter=0  len=7
  0000  6c 69 76 65 76 69 63                            |livevic|
```

**Payload = the raw login of the account that was deleted**, no length prefix,
no padding, `len` delimits it. Seen for logins of 5, 6 and 7 bytes, from four
different actors (`p2-delete.txt`, `p2b-last.txt`, `p3-read.txt`, `p7-514hunt.txt`,
`p9-odds.txt`, `p10-protected.txt`).

`CONFIRMED` — **the 515 goes only to the session that issued the 508.** Six
sessions were watching in `p2-delete.txt` — an idle second administrator, a
second administrator that had asked 512, an account holding only *Can View
Accounts*, an ordinary user, the victim's own live session, and a spare — and
none of them received anything. In `p2-delete.txt` 4b an administrator deleted
its own account from one of its two sessions and **its other session got
nothing**. It is an answer, not an announcement.

| Condition | Answer |
|---|---|
| success | pushed **515**, payload = the login; **no type-1** |
| no such account, empty payload, wrong case | `1/12` |
| target has *Protected Account* (byte 0 `0x80`) | `1/20` — **even from the built-in owner** |
| target has byte 6 `0x02` (unlabelled, below) | `1/20` |
| caller lacks *Can Modify Accounts* (byte 6 `0x08`) | `1/20` |

There is **no separate delete privilege**: byte 6 `0x08` gates 511 *and* 508, one
bit at a time (`p3-read.txt` §4).

`CONFIRMED` — **deleting an account does nothing to its live sessions.** The
session is not disconnected, still answers a ping, and **keeps its privileges**:
`delpriv`'s 512 was answered with a 513 both before and after its account was
deleted (`p9-odds.txt` §2b). What the delete stops is the *next* login — the
server closes the connection before the challenge. A server that drops the
session instead is doing something the vendor does not, and a client must not
expect a 104.

That sits oddly beside 511 taking effect on a live session **immediately**
(below): whatever a session reads its privileges from tracks edits to the account
and yet survives the account's deletion. Neither "the session holds a copy taken
at login" nor "the session looks the account up by name per request" explains
both halves, so this document models neither, and an implementation that picks
one should know it is picking.

`CONFIRMED` — **an account may delete itself, and holding the modify bit is no
protection.** `solead`, a class-2 account carrying *Can Modify Accounts* only in
its own record's override, deleted itself and was answered with its own 515; a
class-0 administrator did the same from one of its two sessions
(`p2b-last.txt`, `p2-delete.txt` 4b).

`OPEN` — whether the **last** account that can administer the server can be
deleted. It looks that way, and it has **not** been shown: the built-in owner
stood in every run, so an administrator was always left behind, and the owner
itself cannot be deleted (above). The state is in fact unreachable while the
owner stands, which entangles this question with the owner question below — if
the owner can be modified into a deletable state, then a server can be emptied
of administrators, and if it cannot, then it never can be. *Experiment:* resolve
the owner ladder below first; this follows from it.

#### 509 Get Account → 510 Account Info

`CONFIRMED` — request = the raw login, no length prefix; the reply is the record
above with the key field masked. Refused `1/12` for an absent login, an empty
payload, a login in the wrong case, a login with a trailing NUL, and a 300-byte
payload. It needs byte 6 `0x20` *Can View Accounts* — **with no exemption for
reading one's own account**: an account holding no account bits is refused
`1/20` for its own login as readily as for anyone else's (`p3-read.txt` §4).

#### 511 Set Account

`CONFIRMED` — request = the same record plus the trailing string, and **the
trailing string alone identifies the account**. The record's own `+0x7a` login is
the *new* login, so one 511 both edits and renames. Two negative controls are
what make this a measurement rather than a reading:

- a 511 carrying the record's login and **no trailing string at all** is refused
  `1/12` — it does **not** fall back to the record's own login (`p4-set.txt` 1c);
- a trailing string naming an account that does not exist is refused `1/12`, and
  the record's own login is not created (1e).

The positive case: record login `target2` with the trailing string `target`
renamed `target` → `target2` and preserved its created timestamp (1b).

| Condition | Answer |
|---|---|
| success | type-1 REPLY, 8 bytes, `0/0` |
| trailing string absent or naming no account | `1/12` |
| new login already taken | `1/13` |
| new login empty or otherwise invalid, class id ≥ 12 | `1/2` — and the account is left untouched |
| caller lacks *Can Modify Accounts* (byte 6 `0x08`) | `1/20` |

Bookkeeping: `+0x48` *modified* is updated, `+0x40` *created* is preserved, and
`+0x7d` becomes the **actor's** login. *Protected Account* does **not** block a
511 — the bit that blocks deletion can be cleared by an ordinary administrator
and the account then deletes normally (`p10-protected.txt` §A).

`CONFIRMED` — **almost nothing is pushed for a 511.** A real-name edit, a bitmap
edit and a rename push nothing, to anybody. The single exception is a **class
change**, which pushes **102 User Changed to every session** — the actor's, the
affected account's own, and three uninvolved ones, all five in `p7-514hunt.txt`
step 9 and both in `p9-odds.txt` §2. A 511 that sets the class to the value it
already has pushes nothing, so the trigger is the class actually *moving*. In
both measured cases the affected account **had a live session**, and the push
describes that session's user; whether a class change on an account that is not
logged in pushes anything at all is untested, and the payload below suggests it
cannot — there would be no user record to send.

`CONFIRMED` — **102's payload is one §6.1 user record**, which is worth stating
because 102 has no entry of its own anywhere in this document. Two captures, name
lengths 5 and 9, both consumed exactly by §6.1's rule
`round4(0x1c + icon + name + len2 + len3)` — 36 and 40 bytes:

```
00 00 00 05   +0x00  user id
00 00 00 00   +0x04  ??
00 00 29 68   +0x08  DCC listen port 10600 (§8)
00 00         +0x0c  icon block length 0 — our client sends no icon
00 00 00      +0x0e  foreground #000000
ff cc 00      +0x11  background #ffcc00, the client default (§6.1)
ff 00 00 00   +0x14  the four bytes §6.1 leaves unlabelled
00 05         +0x18  name length      00 +0x1a   00 +0x1b
50 6c 61 69 6e  +0x1c  "Plain"        00 00 00   pad to 4
```

`GUESS` — those four bytes at `+0x14` are the only field that **moved with the
class**: `ff 00 00 00` for an account pushed into class 0 and `00 00 ff 00` for
one pushed into class 1, everything else in the two records identical in shape.
A class-derived colour would explain both that and why a class change is the one
edit worth telling every client about. *Experiment:* move one account through
three classes in one session and read the four bytes each time; if they follow
the class, set a class colour in the vendor's class editor and see which of them
changes.

#### 512 Get Account List → 513 Account List

`CONFIRMED` — needs byte 6 `0x20`; a non-empty request payload is ignored.
`u32be` count, then one **0x28-byte fixed record** per account followed by two
strings, each record padded to 4 bytes. Confirmed at both extremes — a 63-byte
login and a 255-byte real name — with `consumed == len` exactly
(`p3-read.txt`, `p3-513-varied.bin`):

| Offset | Type | Field |
|---|---|---|
| `+0x00` | `u64be` | **modified** — the record's `+0x48`, *not* created |
| `+0x08` | `u64be` | last login — the record's `+0x50`; 0 until the account first logs in |
| `+0x10` | `u64be` | 0 in every capture — see OPEN below |
| `+0x18` | `u32be` | override indicator: 0 none, 1 `+`, 2 `−`, 3 `+/−` |
| `+0x1c` | `u32be` | 0 in every capture |
| `+0x20` | `u8` | account class id |
| `+0x21` | `u8` | `0xff` iff the class id is 0, else `0x00` |
| `+0x22` | `u16` | 0 |
| `+0x24` | `u8` | login length |
| `+0x25` | `u8` | real-name length |
| `+0x26` | `u16` | pad |
| `+0x28` | | login, then real name; record = `round4(0x28 + login + real)` |

The first record of a 513 the **vendor client** received, byte for byte
(`p6-cli-decoded.txt`):

```
00 00 00 06                 count = 6
00 00 03 a2 7d 27 ed fc     +0x00  modified
00 00 03 a2 7d 28 5a 59     +0x08  last login
00 00 00 00 00 00 00 00     +0x10
00 00 00 01                 +0x18  override indicator = "+"
00 00 00 00                 +0x1c
00 ff 00 00                 +0x20  class 0, +0x21 = 0xff
05 0d 00 00                 +0x24  login 5, real name 13
61 64 6d 69 6e 41 64 …      +0x28  "admin" "Administrator", record = round4(0x28+18) = 60
```

**Two things this document said about the 513 were wrong**, both in §7.1's
one-line entry, and both are the same mistake read twice:

- *"records with two `u8`-length strings (login, class) at +0x1c/+0x1d"*. The
  lengths are at **`+0x24`/`+0x25`** and the second string is the **real name**,
  not the class. The condition never varied was **the server**: on a stock server
  `admin`'s real name *is* `Administrator` and `guest`'s *is* `Guest`, so the two
  readings agree on every fresh install. `caroline-mcdonald` / "Caroline Mcdonald
  The Third Of Her Name" in class **User** separates them, and the class arrives
  as the `u8` id at `+0x20` instead. A client that renders the second string as
  the class shows every account's real name in its class column.
- *"a **0x28-byte fixed record** (two `u64be` timestamps …)"* — with `+0x00` read
  as created. `+0x00` is **modified**. The condition never varied was **whether
  the account had ever been edited**: on every account that has not, created and
  modified are the same value. A 511 moves it — `clsmove` went from
  `3996418215538` to `3996418263531` and matches its own 510's `+0x48` exactly
  (`p4-set.txt` §4).

`CONFIRMED` — the list is **sorted by login, bytewise ascending**, which is not
the same as case-insensitively: `BO` sorts before `aa` (`p1c-classauth.txt`).

#### 514 Account Changed — never observed

`OPEN` — **nothing this round provoked a 514, and one thing that should have
provoked it did not.** 507 create, 511 modify, 511 rename, 511 class change, 508
delete, 504 Set Account Class and 550 Change Own Password were each performed
with five clean-room sessions watching — an idle administrator, an administrator
that had issued 512, an account holding only *Can View Accounts*, an ordinary
user, and the affected account's own live session — and no session received
anything (`p7-514hunt.txt`, whose per-session opcode tally is the artifact).

Then the vendor's **own** 1.620 client was put on it with its Accounts window
open while a scripted administrator created, edited and deleted accounts. The
window did not update, and **it did not even show the account that same client
had just created**: the six screenshots taken across create, edit, delete and its
own save are **byte-identical**, while the screenshots that captured a different
window state differ, so the capture was live and the window genuinely was not
(`p6-05` … `p6-13`, all md5 `5a4005ff…`).

So a KDX Accounts window is a **snapshot refreshed by reopening it** — the client
sends 505 then 512 when the window opens, 509 when a row is clicked, 511 on Save
and 507 on Create, and asks for nothing in between. An implementation that never
sends 514 is not behind the vendor's.

What cannot be claimed is that 514 is *never* sent; only that nothing reachable
from a client provokes it. The one place left is a server whose operator edits an
account in the server's **own** admin GUI — the Windows and Mac builds have one
and the Linux `.lexe` does not. *Experiment that would settle it:* run the
Windows server under Wine with a client attached, edit an account in the server's
own window, and read the client's link.

#### Which bit gates which opcode

`CONFIRMED` — measured **one bit at a time** on a class-2 base, each account
carrying exactly one account bit, each opcode tried from each account
(`p3-read.txt` §4, `p9-odds.txt` §1):

| Byte | Bit | Privilege | Gates |
|---|---|---|---|
| 6 | `0x20` | Can View Accounts | 512 **and** 509 — and nothing else tried |
| 6 | `0x10` | Can Create Accounts | 507 only |
| 6 | `0x08` | Can Modify Accounts | 511 **and** 508 |
| 6 | `0x04` | Can Change Own Password | 550 only |
| 6 | `0x02` | *unlabelled* | nothing the holder may do; see below |

*Can Change Own Password* was confirmed in both directions, which is what makes
it more than a row order: with the bit, 550 answers **551** and the new password
really does authenticate afterwards while the old one does not; without it, 550
answers `1/20` and the old password still works.

This supersedes two static notes this section used to carry: *"Needs create
permission (bit `0x10` at `+0x45`)"* and *"needs a permission bit (`0x20` at
`+0x4a`)"*. Those offsets are into the server's session struct, whose bitmap sits
at `+0x44`; under that base `+0x4a` is byte 6 and `0x20` there is *Can View
Accounts*, which agrees with the 509 measurement — but `+0x45` is byte **1**, and
`0x10` there is *Can Upload Files/Folders*, which the sweep rules out for 507.
Either the two notes used different bases or one offset was mis-transcribed;
**the behavioural table is what to implement**, because it says what the server
enforces rather than where a struct field lives.

`CONFIRMED` — **byte 6 `0x02` is a real bit that is not in this section's
privilege table**, and it is *passive*: an ordinary account carrying it can be
neither deleted nor modified — 508 and 511 both answer `1/20`. Measured with the
actor fixed as a second administrator, one bit at a time, against a plain control
that deleted normally (`p10-protected.txt` §A). It is distinct from *Protected
Account* (byte 0 `0x80`), which blocks 508 only: clearing `0x80` with a 511 lets
the account be deleted, while an account holding `0x02` cannot even be edited to
have it cleared. The built-in owner ships with **exactly these two bits and
nothing else** — `80 00 00 00 00 00 02 00` … in both slots, and because its mask
is zero everywhere else it **inherits the whole Administrator class**. That is
the fact the "second copy" reading hid: the owner looked like the least
privileged account on the server. `OPEN` — what the
editor calls it. *Experiment:* set byte 6 `0x02` on a class, open the class
editor in the vendor client and photograph which row is ticked, which is how the
rest of this table was read.

#### What a live session sees when its account changes underneath it

`CONFIRMED` — **it is told nothing, and it changes behaviour immediately.**
`mutant`'s 512 was refused `1/20`; a 511 from another session granted it *Can
View Accounts*; the **same** session's next 512 was answered with a 513, and
nothing at all arrived on its link in between (`p4-set.txt` §5). So a session's
privileges follow the account rather than a copy taken at login — with the
caveat under 508 above, where the account is gone and the session keeps them
anyway — and a client cannot learn that its own privileges moved except by
trying something.

A **password** change does not disconnect the session either: it keeps
answering, the old password stops working on the next connect and the new one
starts (`p4-set.txt` §6). A **class** change is the one edit that pushes anything,
and what it pushes is 102 User Changed to everybody (511, above).

#### Open questions in this area

- `OPEN` — **whether the built-in owner can modify itself into a deletable
  state.** Three runs disagree and each moved more than one variable, so none of
  them names a rule and none is written down here as one: clearing byte 0 `0x80`
  *and* byte 6 `0x02` in one 511 from the owner's own session succeeded and the
  self-delete then succeeded (`p8-override.txt` §3); clearing `0x80` while keeping
  `0x02` succeeded but the follow-up 511 and the self-delete were both refused
  `1/20` (`p9-odds.txt` §2d); and a *second* administrator could not modify the
  owner at all, drawing **`100/5`** (`p10-protected.txt` §B). *Experiment that
  settles it:* on a fresh server, from the owner's own session, send the two 511s
  in both orders and after each one read back with 509 and attempt the delete —
  one variable per step — and repeat the whole ladder once, because a single
  sample is what produced the disagreement.
- `OPEN` — **error class `100/5`**, which nothing in §7.10's table covers. Seen
  once, for a 511 by one administrator against the built-in owner. Not
  reproduced, and not to be implemented from one sample.
- `OPEN` — the `u64` at **513 `+0x10`**. Zero in every capture, after create,
  modify, rename, class change, login and delete. That is a measured *always zero
  so far*, not a constant, and it is exactly the shape §1 warns about.
  *Experiment:* an account that has been banned, one that has expired, and one
  edited by the server's own GUI.
- `OPEN` — **513 `+0x21`**, `0xff` exactly when the class id is 0 and `0x00`
  otherwise, on accounts whose own record never carried `0xff`. It is derived
  from the class; what it is *for* is unknown. It is not the same byte as a 503's
  `+0x31`, which behaves the same way for class 0 and is equally unexplained.
- `OPEN` — **what gates 504 Set Account Class.** Every 504 measured was sent by an
  administrator holding everything. *Experiment:* the one-bit-at-a-time sweep
  above, with 504 added to the row of opcodes tried.
- `OPEN` — the 24-byte error tail. Every account refusal measured here has all
  sixteen trailing bytes zero, but a **502 naming a class id past the last
  class** came back `1/12` with `00 00 56 41 00 00 01 bd` in that tail — ASCII
  `VA` and 445. That is the non-zero example §7.10 asked for, and it is written
  up there; what it *means* is still a `GUESS`.

#### Two hazards that will bite the next probe here

`CONFIRMED` — **the server flood-protects by request rate.** 200 back-to-back
512s drew two pushed **155 Broadcasts** — *"WARNING: The server has detected that
you are flooding it. If you continue to flood the server, you will be banned."*
then *"Final warning: …"* — and then the server closed the connection
(`p9-odds.txt` §3). Two of these also arrived unread in the middle of a
character-validation sweep and would have been scored as that sweep's results.
Pace requests; about one a second is comfortable. §7.10's `4/119` *Banned for
flooding* is where this ends.

`LIKELY` — **a stock server accepts a limited number of concurrent sessions and
closes the next one before the challenge**, which is the same signature an
unknown account gives (§4.1a) and reads as "the account is broken". Spacing the
attempts two seconds apart did not help, so it is a cap and not the rate limiter
(`p2b-last.txt` §3). The exact number is not settled — the runs that hit it had
other sessions of their own open — and no field in the `%KDXSSTG` blob (§6.7) has
been identified as the setting. This is very likely what the *degrades under
account churn* caution earlier in this section was actually seeing. *Experiment:* open sessions one at a time from a
single process against a freshly started server, counting, then change the
vendor's *max users* setting in the server GUI and count again.

### 7.6 News & chat completions

`CONFIRMED` — verified live against a stock vendor server (`impl/nc_*.py` with
`docker/nc_*.sh`, which planted `vendor/KDXServer.lexe` and drove it; both sets
were removed from the tree in `3b8cf2f` and `git show fd82626:impl/nc_probe.py`
still has them):

| Request | Payload | Response |
|---|---|---|
| 600 Create Newsgroup | newsgroup record (below) with group id 0 | type-1 `0/0` and **nothing else** (below) |
| 604 Set Newsgroup | the same record with the group id filled in | type-1 `0/0` and **nothing else** (below) |
| 601 Delete Newsgroup | `u32be` group id | type-1 `0/0` and **nothing else** (below) |
| 602 Get Newsgroup | `u32be` group id | 603 Newsgroup Info |
| 609 Get News Message | `u32be` group id, `u32be` message id (1-based) | 610 News Message — **the bare record**, no 608 header (below) |
| 612 Delete News Message | `u32be` group id, `u32be` message id | a **pushed** 614 (below) |
| 209 Set Chat Topic | `u32be` chat id, topic len at +0x0a, topic at +0x0c | a **pushed** 210 to every member including the sender, and no reply |
| 218 Get Chat | `u32be` chat id | 219 Chat Info |
| 217 Create Chat | 0x30 header (access masks at +0x14/+0x18/+0x1c, flags `u16be` at +0x28, name len at +0x2a, desc len at +0x2b), then name + description at +0x30 | type-1 `0/0` — **not** a 215 |
| 211 Chat Invite | chat ref (u32be) at +0x00, user count (u16be) at +0x08, u32be user ids from +0x10 | invitees get 212 Chat Invitation |

**217 Create Chat** is the client's *Create Permanent Chat* (Chat window → right-click
the server → Create Permanent Chat…). The three `u32be` masks are per-account-class
access masks — read, send, and set-topic — with bit 31 = class 0 (Administrator).
Verified live: the new chat appears in the 215 Chat List.

`CONFIRMED` — **what each of the three masks actually gates**, measured by
permission rather than by echo, which is the distinction that matters: a server
storing a word and handing it back proves only that it stored it.

| Mask | Gates |
|---|---|
| `+0x14` | **see and join.** A chat omitting a class is absent from that class's own 215 *and* its 202 is refused. |
| `+0x18` | **send.** Of three rooms all admitting class 2 at `+0x14`, only the one naming it here accepted that account's 207. |
| `+0x1c` | **set topic** — by elimination only, and therefore weaker. Guest is refused a 209 even in an all-`ffffffff` room because it lacks the *account* privilege, so the chat mask could never be isolated. |

An **administrator is refused by none of the three**.

`CONFIRMED` — **three masks here is a real difference from §7.6's newsgroups, not
the same mistake twice.** Newsgroups carry *two* `u32be` at `+0x18`/`+0x1c`, and
that entry was wrong for months (documented as two 8-byte per-class bitmaps),
so three masks at `+0x14`/`+0x18`/`+0x1c` deserved the same suspicion. It
survives it: a 217 carrying `80000000`/`40000000`/`20000000`, plus `deadbeef` at
`+0x20` and `cafebabe` at `+0x24`, came back from a 218 with all three words
intact and **both extras zeroed**. The server keeps exactly three and owns the
rest.

`CONFIRMED` — **215 records are padded to a 4-byte boundary.** All three rooms a
stock server ships happen to be 44, 72 and 60 bytes, so an unpadded walk reads
the whole stock list correctly and then desynchronises on the first room anyone
creates. That is the fourth entry in this document to survive because every
sample shared one accidental property; see §1.

The chat reference for 211 is the `u32be` at +0x08 of the 216 Create-Private-Chat
reply (the first word of the chat's 8-byte token); user ids come from the user
list / 103 User Joined.

#### News notifications — 613, 614, and the silence of 604 and 601

`CONFIRMED` — **a post and a message deletion are announced by a 12-byte push;
a group edit and a group deletion are announced by nothing at all.** This is one
run against a stock `KDXServer.lexe` driven by the vendor client, with both
servers' frames dumped side by side for the same edit
(`captures/rust4/news613_probe.py`, `post_push_probe.py`, `post_reply_probe.py`,
`news_ops_probe.py`; summary in `captures/rust4/EVIDENCE.txt`, defect A).

**613 News Message Posted** and **614 News Message Deleted** share one payload:

```
+0x00  u32be   newsgroup id
+0x04  u32be   the message's id      (the new post's on 613, the deleted one's on 614)
+0x08  u32be   the group's message count AFTER the change
```

Both are **pushed, not replied**: counter 0, and field0 is the *server's own*
reference, never the requester's (§4's reply rule is not used here). The actor
is not exempt — the client that sent the 611 gets the same push as every other
connected client, and that push is the whole of what the *server* volunteers.
It is not the whole of the exchange: a 613 names a message and carries none of
its text, and the client answers it with a **609 Get News Message** and renders
the 610 that comes back (below). A 612 pushes the same way, with the deleted
message's id and the count that remains — but a 614 is answered with nothing,
because a deletion needs no text.

Measured three times in one run: newsgroup 3, message ids 2, 3, 4, counts 1, 2,
3 — so `+0x04` tracks the message and `+0x08` the count, and neither field is a
restatement of the other.

**600 Create Newsgroup pushes nothing either, and its old row here was
wrong.** This section used to say a create draws "a 606 refresh to the creator",
and two paragraphs on it admitted that 606 had been read off the creator's own
link with no second client connected, so whether anybody else was told had not
been measured. The experiment it named has now been run, twice, by two
independent probes against a stock `KDXServer.lexe`: a 600 draws a type-1 `0/0`
naming the request — `00 00 00 00 00 00 02 58`, `0x258` = 600, counter 1, eight
bytes — to the creator, and **no 606 to anybody, the creator included**. An idle
observer on its own link watched for 8 s and took nothing; the group is real, and
a later 605 lists it.

```
type 1    counter=1 field0=<the 600's>  payload 00 00 00 00 00 00 02 58
(nothing else, on any link)
```

So all three group-level operations — 600, 604 and 601 — are alike: an eight-byte
acknowledgement to the requester and silence everywhere else. Only the two
*message*-level operations, 611 and 612, push (§7.6's 613/614 above). A creator's
own News window learns about the group it just made the same way every other
window does: by asking 605 again.

Evidence: `captures/vendor-613-614-notify.log` section D (all three rows, poster
and idle observer columns) and a second run recorded in
`captures/rust4/EVIDENCE.txt`. Both were driven against a local container, never
a public server.

**How this row came to be wrong is worth keeping.** It was filled in from
`news_ops_probe.py`, which creates its group *before* the observer thread starts,
so the only 606 in the capture was the creator's own — and the probe reads
replies in order without checking the tag, so the 605 refresh the *client* asked
for a moment later was scored as the 600's response. Every row in this section
that was filled in that way deserves the same suspicion; the ones re-measured
against a tagged dump are marked as such.

**604 Set Newsgroup and 601 Delete Newsgroup push nothing.** Each is answered
with a type-1 `0/0` naming the request — `00 00 00 00 00 00 02 5c` for 604,
`… 02 59` for 601 (major 0, minor 0, opcode = the message type, counter 1) — to
the requester, and *nothing at all* goes to anyone, the editor included:

```
type 1    counter=1 field0=<the 604's>  payload 00 00 00 00 00 00 02 5c
(nothing else, on any link)
```

A rename therefore does **not** reach another administrator's News window; that
window is stale until it asks 605 again. That is the vendor's behaviour, read
off an idle observer's link in the same run, and a server must not improve on
it: an unasked 606 is a frame the vendor never sends.

**The visible consequence, which is why this was worth a run.** With the vendor's
notification the client's News window Count goes to 3 and the post renders the
instant it is made (`captures/rust4/vreg-03-after-post.png`). With this project's
— a 4-byte 613 sent as a *reply* (counter 1, group id only) plus a 606 push — the
Count stays 0 and the message pane reads "(empty)"
(`captures/rust4/reg2-03-after-post.png`), while a reconnect shows every post
(`captures/rust4/reg3-02-group-messages.png`). The store was right the whole
time; only the notification was wrong, which is precisely the failure a
round-trip test cannot see.

`LIKELY` — **no type-1 ack accompanies the 613 or the 614.** The probes above
collect *every* frame the actor's link delivers and recorded the push alone,
and the same probes recorded the type-1 explicitly for 604 and 601 — so the
absence is a reading of the same table rather than a hole in it. `LIKELY` and
not `CONFIRMED` because no run has yet been made whose only purpose was that
negative. *Experiment:* one 611 and one 612 through `news_ops_probe.py`'s frame
collector, reading the actor's link for a type-1 naming `0x263` or `0x264`.

**A note that is worth more than the byte table above.** This project's own code
asserted, in a doc comment, under no tag and with no experiment behind it, that
the 613 payload was *"unrecovered — no 613 from a real server has been
captured"*, and beside it that *"the server also never pushes a new post"*. Both
were false. One probe — three posts, two clients, a stock server, under a
minute — recovered the whole shape. Nothing had ever tested either claim; each
was a guess that hardened into documentation because nothing contradicted it,
and it then justified shipping the broken notification above. **This is the
second such claim falsified in a week** — §7.4's 64 KiB "block size" was the
first, and it cost every download over 64 KiB. A sentence saying something is
unknown is a claim like any other and needs the same evidence or the same
experiment beside it. The rule this document holds itself to from here:
**no bare "unknown"** — either the run that would settle it is named on the
spot, or the claim does not go in.

#### 610 News Message — the frame the client fetches when a 613 arrives

`CONFIRMED` — **the vendor client answers a 613 push with a 609, and it is the
610 that comes back that updates the News window.** The push carries a group id,
a message id and a count and no text at all, so it cannot render anything by
itself; the client turns round and asks. Read off the client's own traffic,
decrypted, with two servers open in one client process — `fd=6` is this tree's
server and `fd=7` a stock `KDXServer.lexe`, and both links show the same three
frames (`captures/rust5/tapA-full.txt`):

```
S->C  613 News Message Posted   cnt=0  len=12   <gid> <message id> <count after>
C->S  609 Get News Message      cnt=0  len=8    <gid> <message id>
S->C  610 News Message          cnt=1  len=..   the record below
```

The client sends the 609 unprompted, 3–5 ms after the push, on the same link.
The 609 is an ordinary request and the 610 an ordinary reply — counter 1, the
requester's own reference, §4's reply rule — unlike the 613 that provoked it.

**610 payload — the bare record, with nothing around it.** No 0x10-byte header,
no count: the payload *is* one 608 record, timestamp first. Measured on the same
post, in the same group, from a stock vendor server and from this tree's — the
vendor's 76 bytes against our 92 (`captures/rust5/probe610.txt`):

```
+0x00  u64be  timestamp (KDX ms since 1900, §6.3)
+0x08  u32be  newsgroup id          <- the group id, not a constant 1 (§7.2)
+0x0c  u32be  message id
+0x10  u32be  0
+0x14  u32be  0
+0x18  u16be  body length
+0x1c  u8     poster NAME length    (the "from" name the client shows)
+0x1d  u8     poster LOGIN length
+0x1e  u8     title length
+0x20         <name><login><title><body>, padded to a 4-byte boundary
```

The vendor's 76 bytes check out: `0x20` + an 8-byte name + a 5-byte login + a 16-byte
title + a 13-byte body is 74, rounded up to 76. Our 92 are those same 76 with
the 608's header (group id, 7, 0, count) glued on the front — the wrong shape
by exactly one wrapper and one word.

**Both differences matter, and that was measured rather than argued.**
`captures/rust5/fix610_proxy.py` is a man-in-the-middle that forwards a whole
session byte for byte and rewrites **only** S->C 610 frames, so the server, the
session and the client process are identical across the three runs and the sole
variable is the 610:

| proxy mode | what the client received | the vendor client's News window |
|---|---|---|
| `--both` | wrapper stripped **and** `+0x08` = the group id | **the post appears** (`captures/rust5/P-06-after-proxy-post.png`) |
| `--strip-only` | wrapper stripped, `+0x08` left at 1 | nothing (`captures/rust5/Q-03-after-strip-only-post.png`) |
| `--gid-only` | wrapper kept, `+0x08` = the group id | nothing (`captures/rust5/Q-07-after-gid-only-post.png`) |

Neither half is sufficient and both are necessary — which is why an A/B against
two whole servers could not have said this, and why the proxy was worth writing.
`captures/rust5/V-02-FINAL-side-by-side.png` is one client showing both states
at once, one post by a third party, nobody touching either window: the node on
our server reads Count 10 with only the Welcome post in the pane, the node on
the same server through the fixing proxy reads Count 14 and is current.

**Why a wrong 610 is worse than it sounds.** A client fetches a group's messages
**once**, with a 607, when the group is first selected, and thereafter relies
entirely on the pushes: re-selecting the group does **not** re-issue a 607
(`captures/rust5/V-01-B-direct-group-selected-and-current.png`). So a server
that pushes a byte-perfect 613 and then answers the 609 with the wrong shape
leaves the user's News board **frozen for the life of the connection**, with no
gesture in the client that would refresh it short of reconnecting. Six posts
across the round-5 runs, from three client processes, and the Count never moved
(`captures/rust5/N-05-both-group-selected.png`,
`N-07-after-post-BOTH-UNTOUCHED.png`, `N-09-after-post-raised.png`,
`N-14-after-python-post.png`, `T-04-after-vendor-post.png`,
`R-01-direct-group-selected.png`).

**Why 612 Delete looked fine while this was broken.** A 614 carries the group,
the message id and the count that remains, and a deletion needs nothing more —
the client already holds the record it is removing. So it issues no 609, the
delete rendered live (`captures/rust5/R-05-after-delete-direct.png`), and the
611 path looked fixed by association. Two pushes with one 12-byte payload, one
of which starts a second exchange and one of which does not.

**What this tree's 610 was built on**, recorded because it is the same class of
error as `+0x08` and the front matter's rule catches both.
`rust/kdx-net/src/news.rs` carried, in a doc comment under no tag: *"Unverified
against the vendor. No 610 from a real server appears in any capture in this
repository … this is what `impl/kdx/events.py` assumes and what
`impl/kdxsrv/records.py` builds, and it is the only evidence there is."* Two of
this project's own implementations agreeing is not evidence — they agreed
because one was written from the other — and the shape they agreed on
round-trips perfectly through this tree's own parser. That is why the tests were
green while every vendor client on the server sat frozen, and it is why the
comment's own words, *no 610 from a real server appears in any capture*, were an
instruction to go and capture one rather than a fact about the protocol.

**Newsgroup record** — shared by 600 Create and 604 Set (the client's *Edit
Newsgroup*), captured from the real client:

```
+0x00  u32be   group id (0 when creating)
+0x10  u64be   timestamp of the group's NEWEST POST; 0 until it has one
+0x18  u32be   read access mask, bit 31 = class 0
+0x1c  u32be   post access mask, bit 31 = class 0
+0x20  ??      8 bytes, meaning not recovered (see the OPEN below)
+0x30  u16be   the group's post count (a client's value is discarded)
+0x32  u16be   archive size in KB (default 50, capped at 1024)
+0x3c  u8      name length
+0x3d  u8      description length
+0x40  <name> <description>
```

`CONFIRMED` — **the access masks are two `u32be` words, read at `+0x18` and
post at `+0x1c`, with bit 31 = class 0** — the same convention this section
already documents for 217 Create Chat's three masks at `+0x14`/`+0x18`/`+0x1c`.
A newsgroup simply has two of them where a chat has three. Three independent
observations, each reproducible, and each from a vendor client driving a stock
vendor server:

1. **The vendor client writes them there.** Its *New Newsgroup* dialog set to
   *Administrator: Read, Post* and nothing else sends `+0x18 = 80000000`,
   `+0x1c = 80000000`, `+0x20 = 00 00 00 00 00 00 00 00`.
2. **The vendor server reads them there.** Given exactly those bytes it stores
   them verbatim, then lets Administrator both read and post, and its own *Edit
   Newsgroup* dialog reads them back as *Administrator: Read, Post* with every
   other class *(No Access)* — a clean round trip through the vendor's own
   writer and its own reader.
3. **The stock group rules `+0x20` out.** *General News* holds
   `+0x18 = ff ff ff ff ff ff ff ff` and `+0x20 = 01 00 00 00 …`, and the
   vendor client's Edit dialog shows **every** class as *Read, Post*. That is
   only possible if `+0x18` and `+0x1c` are the two masks, both `ffffffff`; and
   it is impossible if `+0x20` is the post mask, since `01 00 00 00` would grant
   post to a single class where the dialog grants it to all of them.

`LIKELY` — **`+0x30` is the group's post count**, the same number the 606 record
carries at `+0x10` and the vendor client's News window shows as *Count*. Measured
over one run against a stock vendor server: 0 → 1 → 2 → 3 as three posts arrived
and 2 → 1 as two were deleted, equal to the 606 count at every step; the stock
*General News*'s 1 is its one Welcome post. `LIKELY` rather than `CONFIRMED` on
the strength of a single experiment. This supersedes the older reading — *"a
stock group holds 1 and a client's value reads back as 0"* — which was both
halves of the answer mistaken for a mystery, because it was measured on an empty
group. A client's value being discarded still holds: the count is derived, so a
server should send `messages.len()` and store nothing.

`OPEN` — **the eight bytes at `+0x20`.** A stock server holds
`01 00 00 00 00 00 00 00` there; the vendor client writes zeroes; the server
keeps whichever it is given. Nothing observed so far depends on it, and a
server that echoes what it was given matches the vendor either way.
*Experiment:* 604 a stock group's `01 00 00 00 …` to zeros and back with a
vendor client watching, and read its Edit dialog, its 606 list and its access
decisions for any movement; `captures/rust4/news_dump.py` already prints every
group's raw 603 for the before/after comparison, so this is one run, not a
project.

`CONFIRMED` — **`+0x10` is the timestamp of the group's newest post, and it is
zero until the group has one.** It is the same eight bytes the group's 606 list
record carries at `+0x00` — one number in two records — and the server owns it.
Four questions to a stock vendor server, each reproducible:

1. A group **just created** reads `00`×8 here, *and* `00`×8 at its 606 `+0x00`.
   The server is not withholding a creation time it knows; it knows none.
2. After one 611 both read the new post's own 608 `+0x00`, byte for byte. Posts
   two and three move both again, each time to the newest post's stamp.
3. A **604 does not move it**, and neither does deleting the newest post — after
   deleting the newest of three it stayed on the deleted post's stamp. It is
   written when a post is accepted and never recomputed: a high water mark.
4. A **600 carrying `00 00 00 00 11 22 33 44`** there creates a group whose 603
   reads `00`×8. A client's value is discarded, as at `+0x30`.

Nothing the vendor client *displays* comes from it: the only consumer of 603 is
*Edit Newsgroup*, whose four controls are Name, Description, Archive size and the
per-class table (`captures/ng-edit.png`), and the News window has no date column
(`captures/news-new.png`). That is a black-box statement — the client was not
disassembled for it — and it does not weaken the field's meaning, which is fixed
by the server's own writer.

**An earlier revision of this entry said the opposite** — *"`LIKELY`, the eight
bytes at `+0x10` are zero … in every 603 it has been asked for, its own General
News included"* — and it was wrong on its own evidence. `captures/newsgroup-probe.log`
phase 1 is the stock *General News*'s 603 and reads
`+0x10 = 00 00 03 a2 72 a9 1f 92`; phase 3 is a freshly created group and reads
zeros. The zeros were real and the generalisation was not: the sample was one
empty group.

**Our implementation was writing `now` here, and that was invented** — a `u64be`
in the §6.3 epoch, set at create and again on every 604. It is wrong in both
directions: a group with no posts must send zeros, and a group with posts must
send its newest post's stamp, so a server that zeroes the field unconditionally
trades one divergence for the opposite one (a stock *General News* sends a real
stamp). The fix is a server that stamps the group when it accepts a post, and
nowhere else.

**What the earlier reading cost.** This entry used to describe `+0x18` and
`+0x20` as two 8-byte per-class bitmaps indexed by byte `id // 8`, bit
`1 << (id % 8)`, and it carried a `CONFIRMED` tag. **The tag was never earned:**
it was inferred from how the field *looked* in a stock server's record, not from
watching a vendor client write one, and on that one record the wrong reading and
the right one happen to agree. Recorded here because it is the class of error
this document exists to prevent — under the old rule the client's own
`80000000`/`80000000` decodes as "classes 7 and 39 may read, nobody may post",
so a client that created a newsgroup was **denied access to it** (`1/20`) the
moment it clicked on it.

`CONFIRMED` — **the archive size is 16 bits at +0x32, not 32 at +0x30.** Both
readings agree on anything a client is likely to write, because the high half
is then zero, which is how the wider one went unnoticed. They disagree on the
pattern a real server's own stock group carries, `00 01 00 32`: read as a
`u32be` that is 65586, read as a `u16be` at +0x32 it is 50 - the documented
default. Writing exactly those four bytes settles it, and the server stores
**50** (`impl/newsgroup_probe.py`, phase 6). A `u32be` reading would have had
to clamp 65586 to the cap instead. The cap is 1024: a write of 4464 comes back
as 1024.

Verified live: creating a group with a description and renaming an existing
one both take effect in the 606 list; archive size and both access masks
round-trip through 604 and come back in 603. Nothing else in the record moves:
the id, the `??` at +0x30, the archive size at +0x32, the two lengths at
+0x3c/+0x3d and the strings at +0x40 all round-tripped unchanged in the same
runs — the masks were the only wrong field.

`CONFIRMED` — **603 Newsgroup Info is this same record**, not a variant: id at
+0x00, the two masks, the archive size and the two lengths all sit where 600
and 604 put them, with the name and description following at +0x40. Checked
by writing distinctive values and reading them back (`captures/newsgroup-probe.log`).

Newsgroup records (606) carry the group **id at record+0x08** and the name
(u8 length at +0x16, name at +0x18), 4-byte-padded — the id is what 601/602/609
take.

### 7.7 Private messages

`CONFIRMED` — captured from the real client (User List → click a user → *Send
Private Message*) and validated two-client clean-room.

**300 Send Private Message** — a 16-byte header whose first word is the
**target user id** (`u32be`, the remaining 12 bytes zero), then the message text
as raw bytes to the end of the payload:

```
+0x00  u32be  target user id
+0x04  12 zero bytes
+0x10  message text (no length prefix; server caps at 0x4000)
```

Requires the *Can Send Messages* privilege (bit `0x80` at `conn+0x48`); the
minimum payload is 17 bytes (header + at least one character).

**301 Incoming Private Message** — the server forwards the payload **verbatim**
to the target, having overwritten the leading id with the **sender's** user id.
So 301 has the same layout, read as `{from, text}`.

User ids come from the user list / 103 User Joined. Implemented as
`kdx.messages.build_private_message` / `parse_private_message` and
`Client.send_private_message`.

### 7.8 Folder Access (per-folder ACLs)

Folder Access items hold a set of access privileges (per account class). A folder
is **linked to an item by putting the item name in square brackets at the end of
the folder name** — which is what the stock `Uploads [UL]` and
`Admin Dropbox [DB]` folders do (§7.3). Source: the 1.520 manual, confirmed by
the built-in items below.

`CONFIRMED` — verified live (`impl/fa_test2.py` round-trips create → list →
delete):

| Request | Payload | Response |
|---|---|---|
| 1106 Get Folder Access List | empty | 1107 Folder Access List |
| 1100 Create Folder Access | item record (below) | success, list refresh |
| 1101 Delete Folder Access | raw item name | 1102 Folder Access Deleted |

**1107 Folder Access List** — `u32be` count, then per item a 0x14-byte header
(item id at +0x00, the **linked folder id** at +0x04, name length `u16be` at
+0x10, description length `u16be` at +0x12) followed by the name and
description, each record padded to a 4-byte boundary. A fresh server has three
items: `[Default]`, `DB` (Dropbox) and `UL` (Uploads folder) — and their folder
ids match the base ids in the 401 File List.

**1100 Create Folder Access** — a 0xb8-byte header, the bulk of which is the
per-account-class privilege table (all zero = no access), with **eleven length
bytes at +0xad..+0xb7**; the name length is at +0xad and the description length
at +0xaf. The strings follow.

`CONFIRMED` — the server recomputes the expected size as
`round_up_4(0xb8 + sum of those eleven length bytes)` and **requires the payload
length to match exactly**, so the message must be padded to a 4-byte boundary.
Getting this wrong is silently reported as a generic error.

**Privilege table.** `CONFIRMED` — each account class has a **`u32be` privilege
mask**; the table sits at **+0x0c** in the 1100 record (class 0 = Administrator,
4-byte stride, 32 slots), followed by the special **`[Owner]` entry at +0x8c**.
Established by two controlled captures: setting one privilege for the
Administrator row put the bit at +0x0c, and the same privilege for the `[Owner]`
row put it at +0x8c. In the 1104 Folder Access Info reply the same masks appear
from **+0x0c**, with the item id at +0x00 and the linked folder id at +0x08.

(An earlier revision of this paragraph said +0x10, +0x04 and +0x08, which
contradicted the *Class indexing* note a few lines below and was noticed only
when the Rust port had to pick one. Both implementations use +0x0c —
`impl/kdxsrv/records.py::folder_access_info` and
`impl/kdx/messages.py::parse_folder_access_info` — so the +0x10 reading was
never the one that ran.)

`CONFIRMED` — **bit 31 (`0x80000000`) is "Can See Folder"**, isolated by creating
an item with exactly that one privilege set.

`CONFIRMED` — the fifteen privileges occupy **bits 31..17** of each mask (an
account class with every privilege has mask `0xfffe0000`, which is exactly what
the Administrator row holds on the built-in items, and the client's menu lists
exactly fifteen items).

**The bit order is not the menu order** — the in/out operations are paired:

| Bit | Privilege | | Bit | Privilege |
|---|---|---|---|---|
| 31 | Can See Folder | | 23 | Can Alias-Out Items |
| 30 | Can See Folder Content | | 22 | Can Duplicate-In Items |
| 29 | Can Read/DL Files | | 21 | Can Duplicate-Out Items |
| 28 | Can Create/UL Files | | 20 | Can Delete Items |
| 27 | Can Create/UL Folders | | 19 | Can Rename Items |
| 26 | Can Move-In Items | | 18 | Can Set Item Attributes |
| 25 | Can Move-Out Items | | 17 | Can Modify File Contents |
| 24 | Can Alias-In Items | | | |

Derived from four independent observations that all agree:

1. An item created with **only** "Can See Folder" set produced bit 31.
2. `UL`'s stored User-class mask `0xfde00000` decodes to exactly the ten
   privileges the client shows ticked for that item (and the five it shows
   unticked).
3. `DB`'s stored User-class mask `0x9d400000` decodes to exactly the six ticked
   privileges the client shows — see-folder plus the three *-in operations and
   the two create operations, **without** "Can See Folder Content", which is what
   makes a drop box a drop box.
4. An item created with three privileges ticked (Create/UL Files, Delete Items,
   Read/DL Files) produced `0x30100000`, matching this table exactly.

5. An item created with **only "Can Move-Out Items"** ticked produced exactly
   `0x02000000` — bit 25 alone.
6. An item created with **Move-Out + Rename + Set Item Attributes** produced
   `0x020c0000` — bits 25, 19 and 18, and no others.

Those last two observations close the table. Bit 25 is pinned outright by (5);
(6) then constrains *Rename* and *Set Item Attributes* to bits 19 and 18, and the
individual assignment follows the same descending menu order every other group
obeys. **Can Modify File Contents = bit 17** is then airtight by elimination — it
is the only name left and the only bit left.

The one residual assumption is the ordering *within* the pair {19, 18}; a single
capture ticking only "Can Rename Items" would settle it, though it would have to
contradict the ordering rule the other thirteen bits follow.

`CONFIRMED` — **the 1104 record's layout, and the item id is at `+0x04`.**

| Offset | Type | Field |
|---|---|---|
| `+0x00` | `u32be` | `??` — **zero in all three captures** |
| `+0x04` | `u32be` | **item id** |
| `+0x08` | `u32be` | linked folder id |
| `+0x0c` | 32 × `u32be` | per-class privilege masks, class 0 first |
| `+0x8c` | `u32be` | the `[Owner]` entry |
| `+0xad` | `u8` | name length |
| `+0xaf` | `u8` | description length |
| `+0xb1` | `u8` | **identifying name** length — 1105 only (below) |
| `+0xb8` | | the strings in order, then padding to a 4-byte boundary |

**The number is at `+0x04` in a 1104 and at `+0x00` in a 1107 record**, which
is worth stating because the same field in two places reads like a misreading.
`captures/rust21`'s three 1104s carry 0 at `+0x00` and **1, 0 and 2** at
`+0x04` — exactly what the same server's 1107 gives `[Default]`, `UL` and `DB`.

`OPEN` — **what that number means.** It is not an item handle. Across
`captures/fa-1107-multi.bin`'s seven items — six of them created through 1100 —
**every created item carries 0**, and so does the stock `UL`. Only `[Default]`
(1) and `DB` (2) differ. So it cannot address an item, and nothing may key on
it: an edit keyed on it would match whichever zero came first, which on a stock
share is `UL`.

**Items are addressed by NAME.** 1101, 1103 and 1105's identifying string all
take the item's raw name, with no length prefix and no path block, and the names
in every captured list are unique. *Experiment:* create two items through 1100
in a known order and read the 1107; if the number stays 0 for both it is not a
counter at all, and the class of thing it could be narrows to a type or a flag.

**A 1107 is sorted by name.** `[Default]`, `DB`, `UL` on a fresh server —
alphabetical, not creation order — and `fa-1107-boundary.bin`'s nine items are
in the same order, so it is not a coincidence of three.

**The reply's lengths are `u16be`; the request's are `u8`.** `+0xac` name,
`+0xae` description, `+0xb0` identifying name. Every value a request can carry
has a zero high byte, so a `u8` at `+0xad`/`+0xaf`/`+0xb1` reads the same number
and no captured frame can tell the two apart — `fa-1104-B255.bin` shows the
shape as `0004 00ff` for a 4-byte name and a 255-byte description. §7.5's own
note above measured the asymmetry from the other side: a size-consistent `u16be`
description in a **1100** was refused while the `u8` form stored 44 characters.

**The record is padded to 4.** Those three are 196, 204 and 284 bytes where
`0xb8 + name + description` is 194, 201 and 281 — pads of 2, 3 and 3. A reader
driven by the length fields cannot notice, which is how an implementation comes
to omit it; re-encoding a captured record and comparing is what finds it.

**1105 Set Folder Access adds a third string**, the *identifying name*, whose
length is the `u8` at `+0xb1` and whose body follows the description. It says
**which** item is being edited, which is what lets the record's own name field
be the *new* name — an 1105 matched on the record's name alone would look for a
name that does not exist yet. `impl/kdx/messages.py::build_set_folder_access`
builds this shape, and it preserves the header wholesale (`info_record[:0xb8]`),
which is why it carries the id correctly without knowing where it is.

`CONFIRMED` — **the three stock items in full**, read off a fresh 1.620 server
with a 1106 → 1107 and then a 1103 → 1104 per item (`captures/rust21/`, with the
four frames saved beside the log):

| item | id | folder id | classes 1–31 | class 0 | `[Owner]` |
|---|---|---|---|---|---|
| `[Default]` | 1 | 0 | `0xe0a00000` | `0xfffe0000` | 0 |
| `UL` | **0** | 43 (`0x2b`) | `0xfde00000` | `0xfffe0000` | 0 |
| `DB` | 2 | 44 (`0x2c`) | `0x9d400000` | `0xfffe0000` | `0xfffe0000` |

The two masks in the bit-table evidence above are the classes-1–31 column of the
last two rows; this adds `[Default]`, the item ids, the owner column and the
fact that **class 0 holds every privilege in all three items**, which the class
indexing note below already implied.

Three consequences worth stating because an implementation will get them wrong
otherwise:

* **`[Default]` grants `alias_out` and `duplicate_out` but neither `_in`.** An
  ordinary account may take a copy or an alias *out* of the shared folder and
  may not put one back — the destination it can put one in is `UL`, which holds
  both. That the two ends are separate privileges is visible on a stock share
  without configuring anything.
* **No ordinary class holds `delete_items`, `rename_items` or `move_out` in any
  stock item.** Granting §7.5's *Can Delete Files/Folders* to a class therefore
  does nothing on its own: the folder table is the binding constraint and has to
  be changed as well.
* **`DB`'s owner mask is the only non-zero one.** The owner of a drop box can
  read back what has been put in it; nothing else on a stock server uses the
  `[Owner]` entry at all.

`[Default]`'s description is *"If a folder and its parents do not specify an
access item, this item is used by default."*, `UL`'s is *"Uploads folder."* and
`DB`'s is *"Dropbox."*

**Class indexing.** In the 1104 Folder Access Info reply the per-class masks start
at **+0x0c** (class 0 = Administrator, then User, Guest, Custom Class 1…), which
is why the built-in items show `0xfffe0000` there — administrators hold every
privilege.

Verified end to end: a mask built with `folder_privilege_mask("see_folder",
"see_folder_content", "read_files")` is stored and read back byte-identical via
1103/1104. Implemented as `kdx.messages.folder_privilege_mask` /
`decode_folder_privileges`, with `build_create_folder_access(...,
class_privileges={class_id: mask}, owner_privileges=mask)`.

### 7.9 Search and monitoring

`CONFIRMED` — verified live (`impl/opt_test.py`):

| Request | Payload | Response |
|---|---|---|
| 450 Generate Catalog | empty | 451 Generate Catalog (S) progress |
| 452 File Search | 0x58 header, term length at +0x54, term at +0x58 | 453 File Search (R) |
| 802 Get Process List | empty | 803 Process List |
| 142 Get Connection Monitor Info | empty (send 140 Open first) | 143 Connection Monitor Info, or `1/3` if it is not open |

`CONFIRMED` — **the Connection Monitor is a per-session subscription that
starts closed.** A session that has never sent a 140 answers `1/3` to a 142, and
so does one that has sent a 141 Close; between them a 140 makes 142 answer 143,
and a second 140 changes nothing. The state does not leak across connections —
one session closing its monitor leaves another's open, and opening one does not
open the other's (`captures/accounts/p15-monitor.txt`).

`1/3` is worth naming because it is neither of the two answers a reader would
expect: not `1/20`, which would say the account lacks the privilege, and not a
143 with no rows. A client that treats every type-1 as "denied" will report a
permissions problem to a user whose only mistake was not opening the window.

140 and 141 are answered with **silence** — no reply, no push, and no `0/0` ack.
Eight seconds of listening after a 140 also produces nothing, which settles the
other half: the subscription pushes nothing on its own, and the client's window
is filled by polling 142.

This project first read the same sweep as saying the monitor starts *open*. That
probe scored every reply that was not `1/20` as a pass, so the `1/3` counted as
success — the gate it identified was still right, but for the other reason.

`CONFIRMED` — **451 Generate Catalog is 8 bytes: a `u32be` state and a `u32be`
count of items catalogued so far.** A real 1.620 server sends `(0, 2)` as it
starts and `(1, 11)` when it finishes; adding four files to the share and asking
again made the second number 15, which is what identifies it as a count and not
a percentage.

There is therefore **no total to divide by**, so a client cannot honestly draw a
proportional progress bar - only the running count and whether it has finished.

Both 451s are **pushes**, not replies: each carries the server's own reference
with counter 0 (`0xd0c69df3` then `0xd0c69df4` in
`captures/accounts/p12-seven.txt`), and no type-1 ack follows them. A server
that answered the first 451 as a reply to the 450 would be sending the right
bytes in the wrong frame.
`captures/` has both frames.

**File search** requires a catalog: the server refuses 452 unless a catalog has
been generated (450), and the request needs the *file search* privilege
(bit `0x04` at `conn+0x4b`) and a payload of at least 88 bytes.

**453 File Search (R)** — `u32be` count, then per hit a 0x38-byte header (file
size at +0x04, created/modified timestamps at +0x08/+0x10) followed by the file's
**full path in the §7.3 path encoding**, 4-byte aligned. Verified: searching
`txt` returned `Uploads [UL]/notes.txt` (5 bytes) and `Uploads [UL]/readme.txt`.

**143 Connection Monitor Info** — `CONFIRMED`: **no preamble**, then per
connection a **0x68-byte header**, with the strings from +0x68 and each record
padded to a **4-byte** boundary. There is no count field, so parse until the
buffer ends.

```
+0x00  u32be  connection id — sequential, and NOT the user id
+0x04  u32be  task; 0 in every stock record captured        LIKELY
+0x08  u64be  \
+0x10  u64be   > KDX timestamps (§6.3); the detail pane draws
+0x18  u64be  /  two of them as "Login time" and "Idle since"  LIKELY
+0x60  4x u8  nickname, login, account class, peer address lengths
+0x68         the strings, record padded to 4
```

**This entry previously said a 4-byte preamble, a 0x64 header, lengths at +0x5c
and padding to 8, and it carried `CONFIRMED`.** That reading is **+4 on the
record start and −4 on the length offset**, and the two errors cancel: every
string comes out correct whenever the padding happens to land the same way under
both rules, which is most of the time. It was verified against two simultaneous
logins whose string lengths happened to fall on a safe residue, and it stayed
wrong for as long as every later capture did the same.

What separates the two readings is not the strings but **whether the walk ends
exactly on the payload**: the four bytes are gained once per record and never
given back, so the drift is invisible per record and unmistakable at the end
(`captures/rust8/analyse_143.py`). A stock server's 143 does not close under the
old rule and does under the new one, and only the new one recovers the
sequential connection ids. On a divergent residue the vendor client drew **one**
row where a stock server drew five, with every row's task reading "Idle" instead
of "Main" — the id and task fields being exactly one dword apart.

This is the seventh entry in this document falsified by varying a condition the
original run held fixed, and the first where the error was a **pair** that
cancelled rather than a single wrong field. §1's rule covers it, but the shape
is worth naming on its own: two mistakes that agree with each other reproduce
every observation until the one case where they do not.

**803 Process List** — `CONFIRMED`: a **0x20-byte preamble**, then per process a
**0x3c-byte header** with the owner length at **+0x39** and the command-line
length at **+0x3a**; the command line and then the owner follow at +0x3c, each
record padded to a **4-byte** boundary. Verified against the container's real
process table. The manual's Process Monitor can also terminate processes (804).

`CONFIRMED` — **the 0x20 preamble is not filler.** Measured twice against a
stock server with three processes started in between:

```
+0x00  u64be  memory in use    3414204416 -> 3417038848   (the bar reads "3.1G")
+0x08  u64be  memory total     6207385600, unchanged      ("5.7G")
+0x1c  u32be  process count    8 -> 12, exactly the record count
```

The count is the field that matters to a client: given a zeroed preamble it
draws **no rows at all** and a status bar reading "0, 0 processes", however many
records follow it. A server whose record shape is right and whose preamble is
zero therefore looks exactly like a server with no processes.

`CONFIRMED` — **the client opens the Process Monitor with 800, never with 802.**
A tap of the vendor client's own stream shows `800 Open Process Monitor` answered
directly with an 803 reply; 802 appears nowhere in it. 802 is the window's
Refresh (^R). A server that dispatches only 802 answers the menu item *"Access
Denied. (ID 1/20) — Operation: Open Process Monitor"* over a window stuck on
"Waiting for reply...", which is what this project's own server did — the round
that added 802 probed the opcode this document names rather than the one the
client sends.

There is **no subscription gate** here, which is the opposite of the connection
monitor's 140: a session that has never sent an 800, and one that has sent an
801 Close, both get a full 803 for an 802. 801 is answered with silence. (The
*privilege* gate is a separate question and is in §7.5's table: byte 10 `0x80`.)

`CONFIRMED` (negative) — the **tracker opcodes (700–721) are not part of the
KDX Server protocol at all.** They are silent on a stock server because the
server never dispatches them: scanning both binaries for each opcode as an
immediate finds **zero references in `KDXServer.lexe`** and **3–7 references each
in `KDXClient.lexe`**. The client speaks them to a **separate KDX Tracker host**,
which the 1.520 manual confirms — the Trackers panel registers your server with a
tracker at its own address, "like a directory or a phone book".

So a KDX *client* implementation would need them to browse tracker listings, but
a KDX *server* implementation does not. (One byte sequence in the server matches
the 720 immediate; it is not at a dispatch site and is treated as coincidence.)

#### 7.9a KDX Tracker (700-703)

A **tracker** is a third Haxial program, `KDXTrackerServ` (1.111), that keeps a
directory of servers so clients can find them. Recovered by running a tracker,
a server and the original client together and tapping the client
(`docker/tracker-vnc.sh`, `captures/tracker-cli.log`).

`CONFIRMED` — **the tracker listens on TCP 10800** and prints
`KDX TrackerServ started on <addr>:10800`. Its console takes `exit`, `quit`,
`about`, `info`; `info` reports connections, **Number of Servers** and a **UDP
Packet Counter**, so the directory is fed over UDP while clients read it over
TCP.

`CONFIRMED` — **the tracker link is an ordinary KDX connection.** Same framing,
same block cipher, same handshake. The client sends the **36-byte no-login
opener at version `0x01100000`** (the shape §8 uses for DCC) and the link is
keyed with the **guest master key**, `master_key("")` — the manual's instruction
to leave login and password empty is literal. Everything below is a normal
frame on that connection.

**700 Group List** (client -> tracker). Empty payload.

**701 Group List (R).** `u32be` group count, then one record per group:

```
+0x00  u16be  number of servers in the group   (the "Count" column)
+0x02  u32    0
+0x06  u8     name length
+0x07  u8     description length
+0x08         name, then description
```

The count is **u16be**, not u32be: a group holding one server carries
`00 01 00 00`, which read as a u32be is 65536. (Counts of 0 and 1 have been
observed; a count above 255 would also separate this from a `u8` at +0x01.)

Each record is padded to a **4-byte boundary**: `round4(8 + name + desc)`. A
stock tracker ships eight groups — Business, Chat, Education, Games, General,
Macintosh, Trackers, Windows — each with an empty description.

**702 Server List** (client -> tracker). Names the group to list, in the same
shape as a 701 record minus the count:

```
+0x00  u16    0
+0x02  u8     name length
+0x03  u8     0
+0x04         group name
```

**703 Server List (R).** **Length 0 when the group is empty**, which is what the
client shows as `(empty)`. Otherwise a `u32be` server count, then one record per
server:

```
+0x00  u64be  KDX timestamp (§6.3) — when the server last registered
+0x10  u16be  users online
+0x19  u8     name length
+0x1a  u8     description length
+0x1c  u32be  IPv4 address                     (7f 00 00 01)
+0x20  u16be  port                             (0x29cc = 10700)
+0x22         name, then description
```

Length is `round4(0x22 + name + description)`. Verified against a server named
"Recovery Test Server" with a 31-character description on 127.0.0.1:10700: the
record measures 88 bytes and the payload is 4 + 88 = 92.

`CONFIRMED` — **+0x00 is a `u64be` timestamp, and an earlier draft tested only
half of it.** The table used to call +0x00 a `u32be` "constant for a given
server across every registration it sends; not a timestamp in any epoch tried".
Those first four bytes are `00 00 03 a2` — which is not a timestamp because it
is the *high dword* of one. Read as the full eight bytes,
`captures/tracker/trk-703-oneserver.bin` gives 3,995,993,697,030 ms since
1900-01-01, or 2026-08-17 22:14:57 UTC: about twenty-eight minutes before that
capture was taken. Its apparent constancy across registrations is just how
slowly the high dword of a date moves.

`CONFIRMED` — **+0x10 is the user count.** It read `00 00 00 00` with nobody on
the server, `00 01 00 00` after one user connected, and `00 03 00 00` with
three — only that one byte moved. u16be, matching the group count; a value
above 255 would separate it from a `u8` at +0x11.

The count follows the server's **registration**, not the connection: it took
about seven minutes to catch up after the third user joined, so a tracker
listing is a recent snapshot rather than a live figure.

`OPEN` (reframed, and the old framing was wrong) — there is **no "Date Online"
column**. Driving the real client's Connection Monitor against our own server
(`captures/connection-monitor.png`) shows what it actually has: columns **User
Name, Task, File Name, Size, Progress**, and a detail pane below reading
**User, Acct Class, Address, Login time, Idle since, Task, File Name**. So the
two timestamps to account for are *Login time* and *Idle since*.

Two further facts, both from that session:

- the pane is fed **entirely from 143**. The client polls 142 while the window
  is open and issues no other request when a row is clicked, so nothing arrives
  from 152 Get User Info to fill it.
- our record renders the **User Name** column but the client reports *"0
  downloads, 0 uploads, 0 users, 1 connection"* and will not let the row be
  selected, leaving the pane blank. Something in the header marks a connection
  as belonging to a *user*, and we do not send it.

That is the question to chase, not the timestamp offsets: with the row
unselectable the pane never renders, so no amount of stamping candidate offsets
can be read back. A probe that stamps a distinct year at ten candidate `u64`
offsets is in `probes/serve.py` and is ready to read the moment a row can be
selected — it already shows the Size column picking up one of them (rendered as
"7.6E"), which is how several unexplained header bytes will fall out.

`CONFIRMED` — **the frame's field0 correlates a reply with its request.** The
client numbers its requests (`0c75bd81`, `82`, `83`) and each 701/703 comes back
carrying the field0 of the 702 that asked for it. This matters because a client
may have several group requests outstanding.

**Registration (server -> tracker) is UDP.** A server with "Register with
Trackers" ticked sends a **UDP datagram to the tracker's port** (10800) at
startup and then every ~7 minutes. Its length varies with the strings it
carries — 80 bytes for a short name, 128 for the vectors in
`captures/tracker/udp-reg-*.bin`. The Trackers settings panel supplies a name,
comments, login, password and the groups; the tracker's own address is *not* in
the datagram — the tracker records the packet's source IP as the server's, like
Hotline.

`CONFIRMED 2026-08-30` — **the datagram is obfuscated with a keyless keystream,
not the block cipher.** There is no key at all. `KDXServer.lexe` fcn
`0x0804a454(dst, src, len)` XORs each little-endian 32-bit word with
`bswap32(state)`, where `state` starts at a baked-in seed and steps through an
LCG (in-place twin at `0x0804a4b4`):

```
state = 0xa5a16c4a
for word i in 0 .. len//4:
    out[i] = in[i] XOR bswap32(state)
    state  = (state * 0x41d28485 + 0x322b) mod 2**32
```

The seed and constants are constants, so the keystream is identical for every
server and every datagram, and XOR makes it its own inverse.
`tools/tracker/registration.py` builds and parses one; it decodes both a
datagram caught live and the older `udp-reg-*.bin` to clean `%KDX` records, and
re-encoding round-trips exactly. **The datagram layout:**

```
+0x00  "%KDX"                 magic
+0x04  version u16 = 0x0010   then reserved
+0x08  16-byte id             per server run — the ONLY field that differs
                              between two registrations of the same server
                              (which is udp-reg-2 differing from udp-reg-0/1)
+0x18  port u16               transaction port 10700 (0x29cc), in a u32
+0x1c  ...                    user count, TLS port, ... — zero on an idle
                              single-volume server
+0x34  u8 login_len
+0x35  u8 name_len
+0x36  u8 desc_len
+0x38  u8 group_len
+0x40  login, name, description, group   concatenated, in that order
```

How it was caught: the vendor SERVER runs fine natively (only the client
segfaults on a modern host), so a fresh server was configured to register with a
local `KDXTrackerServ` (via the vendor client's *Server Settings → Trackers*,
which grew `KDXServer.stg` from 476 to 532 bytes), then run alone under gdb with
no clients — the registration was the only traffic. It fires at **startup**, not
only on the timer. `sendto` carried an 80-byte datagram to :10800 and **none of
the three known cipher routines was called** (ENC `0x0806565c`, DEC `0x08066024`,
HDR `0x0804a510`); the transform was read from the `0x0804a454` call just before
the send (`captures/tracker/EVIDENCE-solved.txt`, `udp-reg-live-80.bin`).

This retires the earlier `ECB with the KDX block cipher` reading: a fixed
keystream is deterministic and per-position too, so "identical content ->
identical bytes, two blocks differ" was the keystream's signature mistaken for
ECB-no-nonce. It also explains the tracker-side dead end — replaying a datagram
never hit the tracker's block cipher (`captures/rust-tracker-key/EVIDENCE.txt`)
because **registration never uses the block cipher at all**.

Both directions are now complete: reading a tracker (the TCP 700–703 the manual
describes) and **registering a server** (this UDP datagram). A clean-room server
can register — fill the record, apply the keystream, send 80–128 bytes to the
tracker's :10800.

`CONFIRMED` — **the greeting (message of the day) is the section after the
strings**, and it is what §6.7a's writer used to refuse to touch. Recovered by
setting one through the original client's *Server Settings → Greeting* panel on
a real 1.620 server and reading the blob back (`captures/settings-171-greeting.bin`,
`settings-171-nogreet.bin`):

```
strings_end = round4(end of the four strings)
+strings_end      u32    0
+strings_end+4    the greeting text, NUL-terminated   (absent when there is none)
+0x28             u32    4 + len(text)   - the section size, NOT counting the NUL
+0x34             u32    the whole message length
+0x93             u8     2 = show the greeting, 0 = do not
```

Three details that each cost an experiment:

- **`+0x93` is the switch, not the text.** Toggling *Enable Greeting* off and
  saving changes exactly one byte of a 240-byte blob: `0x93`, from `02` to `00`.
  The text stays, so a host can silence the greeting without losing it.
- **`+0x34` is the total length, not `strings_end + 4`.** The old writer
  hardcoded the latter, which is the same number only when there is no
  greeting. With one, a real server accepted the message, applied the flag, and
  stored an **empty** string - it had read only as far as the length said.
- **`+0x28` excludes the terminator**: 4 with no greeting, 23 for a
  19-character one.

Verified end to end against a real server: writing a two-line greeting through
172 and reading 171 back returns it exactly, newline included, with the name
untouched. `impl/tests/test_settings_greeting.py`.

### 7.10 Server administration and session extras

`CONFIRMED` — verified live (`impl/adm_test.py` exercises all of these in one run):

| Request | Payload | Response |
|---|---|---|
| 108 Ping | empty | 109 Pong |
| 112 Get Server Greeting | empty | 107 Server Greeting, **pushed**, and nothing else — no type-1 ack |
| 113 Get Extra Server Info | empty | 114 Extra Server Info |
| 115 Get My Address | empty | 116 Your Address |
| 152 Get User Info | `u32be` user id | 153 User Info (§6.7b) |
| 140 / 141 Open / Close Connection Monitor | empty | subscribe / unsubscribe — **no reply** |
| 142 Get Connection Monitor Info | empty | 143 Connection Monitor Info |
| 170 Get Server Settings | empty | 171 Server Settings Info |
| 180 Server History Join | empty | 181 (R), then 183 pushes |
| 182 Server History Leave | empty | — |
| 154 Send Broadcast Message | 16-byte header, then the text | every user receives 155 |
| 504 Set Account Class | the 503 header + name + second string (see §7.5) | success |
| 550 Change Own Password | the new **master key** (§4.4) | 551 Done |
| 1103 Get Folder Access | raw item name | 1104 Folder Access Info |

`CONFIRMED` — **112 Get Server Greeting**, client to server, empty payload,
answered with **107**. The greeting is normally pushed unasked at login, so
nothing needed to request it and neither implementation had this; the client's
*Commands → server → Show Greeting* is what sends it, and against a server that
does not answer, the client says `Operation: Unknown!`.

Confirmed from both ends, which is worth the sentence because one end alone
would not settle it. The **vendor client** sends it: instrumenting our Python
server's dispatch and clicking the menu item logs `[op] 112 len=0`. The
**vendor server** answers it: our client sending a bare 112 to `KDXServer.lexe`
gets a 107 Server Greeting of 18 bytes back. The answer must be framed as a
**push** and not as a reply — see below.

`CONFIRMED` — **the whole answer is that one pushed 107.** The vendor server
sends no type-1 acknowledgement with it: our client put a bare 112 to a stock
`KDXServer.lexe` and read everything that came back on the link, and it was one
push-framed 107 of 18 bytes and then silence.

This document previously described the answer as a pushed 107 **plus a type-1
`0/0`**. That was **our** shape, not the vendor's: our server acks every request
it routes, so the ack in the 112 exchange came from our own dispatcher and was
written down as though it had been observed. Corrected here because an
implementer copying it emits a frame the vendor never emits.

It also makes this section's type-1 entry, further down, too strong where it
called `0/0` the ack that **every** request receives; that sentence is corrected
there. What survives is that a `0/0` is an acknowledgement and not a failure, so
a client must never read one as an error. How many other requests the vendor
answers without one is `OPEN` — 112 is the only request whose whole answer has
been read off a vendor server frame by frame.

The push framing itself is not ours and is not in doubt: the vendor server frames
its own 107 the same way, which is the second, independent reason to believe the
rule the next paragraph records from the client's side.

`CONFIRMED` — **107 Server Greeting is push-only: the 107 answering a 112 must
carry push framing.** §8.1's reply rule — a reply echoes the request's `field0`
and sets the header counter to 1 — does not hold for this type. Observed both
ways against the vendor client, with the *same payload bytes* in each run and
only the framing changed:

| 107 framed as | `field0` | counter | vendor client does |
|---|---|---|---|
| reply, exactly as §8.1 prescribes | the 112's | 1 | **nothing** — no window, no error |
| push | its own reference | 0 | opens the greeting window with the full text |

The silence is what makes this expensive: there is no type-1 back, no dialog and
no log line, so a server obeying the rule correctly looks to its author like a
server whose greeting *text* is wrong. Stated as observed — 107 is the one type
we have caught behaving this way — and it means the reply rule is **not
universal**: at least one type is push-only (§8.1).

`CONFIRMED` — **155 Rcv Broadcast Message** has a **28-byte** header, *not* the
16 bytes the 154 request uses, followed by the message text as the remainder.
The sender's user id is a `u32be` at `+0x00`; the rest of the header was zero in
every capture. Verified live: broadcasting `"ABCDEFGH"` produced a 36-byte
payload with the text at offset 28. Reading it with 154's 16-byte header leaves
12 NUL bytes in front of the message. Implemented as `messages.parse_broadcast`.

**116 Your Address** is a `u8`-length-prefixed string. **114 Extra Server Info**
carries the server host's OS description — a `u8` length at +0x2c, three pad
bytes, then the string (e.g. `Linux 6.8.0-117-generic …`). **171 Server Settings
Info** returns the server's settings blob, which begins with the `%KDXSSTG`
magic — the same format as the on-disk `KDXServer.stg`.

**180 Server History Join** subscribes to a **live administrative audit log**:
after joining, the server pushes a 183 *Server History Added* for each action
(logins, folder-access reads, password changes …) naming the address, nickname
and login responsible.

**550 Change Own Password** never sends the plaintext — the request body is the
new password's 32-byte master key, exactly as §4.4 derives it. Verified end to
end: after the call the old password is rejected and the new one logs in.

`CONFIRMED` — **504 Set Account Class** takes the 503 record's `0x38`-byte
header plus **the name and the second string only**, with the lengths at `+0x34`
and `+0x35` restated for what is actually sent, padded to 4 bytes. The server
appends the caller's login as the third string (length `+0x36`) when it stores
the record, so that string must be dropped from the request.

Echoing a 503 reply back unchanged is what fails: its `+0x34` length still
describes a record whose trailing modifier login is present, so the server reads
past the name and stores an **empty** one. That is the corruption an earlier
session hit and recorded as `OPEN`; the layout was then read off handler
`0x080553c8` and confirmed live — renaming class 5 to `Stewards` took effect and
came back with `modified_by = admin`. Implemented as
`messages.build_set_account_class`; probe `impl/class504_verify.py`.

`CONFIRMED` — **type 1 is `u16be` major, `u16be` minor, `u32be` opcode
answered.** Haxial's own error page writes these as *"ID major/minor"* and names
several: `1/4` *Operation is unimplemented*, `1/20` *Access Denied*, `2/101` out
of memory, `4/106`–`4/109` network failures
(`analysis/haxial-site/errors.txt`). `0/0` is an acknowledgement of success, so
a type-1 frame arriving is not the same as a request failing. It was recorded
here as the ack that **every** request receives; 112 Get Server Greeting is one
the vendor server answers without any type-1 at all (above), so a client must
not wait for one.

`CONFIRMED` — **three more codes, seen live** while driving the Rust CLI against
the vendor server (2026-08-21):

| Code | Meaning | Seen answering |
|---|---|---|
| `3/104` | no such folder | 400 Get File List on a path that does not exist |
| `3/103` | no such file | 412 Download File on a path that does not exist |
| `4/119` | **Banned for flooding** | named by the server itself in its own `Error Journal.txt` |

Class 3 was previously "undocumented entirely" and now has two observed
contexts; both are *this thing is not there*, which is what a reader of a bare
`3/1xx` most needs to know. `4/119` is the **automatic** ban — the server
imposes it on a source address that connects too fast, which is a different
mechanism from the administrator's ban of §7.10 and needs no privilege at all.
It was found the way such things usually are: a session opening connections
quickly enough to trip it, after which every login from that address failed at
`0/36 bytes` while logins from elsewhere still worked.

An earlier reading treated the first six bytes as padding and recovered only the
opcode, which was enough to tell success from failure but not *why* — and before
that, sessions read the ever-present ack as an error and concluded the opposite
of the truth, which is what made the 504 claim above look confirmed while the
rename was corrupting the class.

Refusals observed, now named:

| Frame | Meaning | Answering |
|---|---|---|
| `0001 0014` | **Access Denied** | 411 rename by a non-admin; 423 Set Volume Info even *as* admin |
| `0001 000a` | 1/10, not on the errors page | 409 with a malformed path; 1100 with a bad record |
| `0001 000c` | 1/12, **the thing named does not exist** | 602 / 607 / 609 naming a group id that does not exist; 508 / 509 / 511 naming an account that does not (§7.5); 502 with a class id past the last class |
| `0001 000d` | 1/13, **that name is already taken** | 507 creating an account whose login exists, 511 renaming one onto another (§7.5) |
| `0001 0002` | 1/2, **the request or a field in it is invalid** | 507 / 511 with a bad login, a bad class id or a truncated record (§7.5) |
| `0003 0076` | 3/118, class 3 is undocumented | 402 Create Folder at the volume root |

`CONFIRMED` — **a vendor type-1 that reports a failure is twenty-four bytes; one
that acknowledges success is eight.** The eight documented above are the whole of
an ack and the whole of what any reader needs, but the frame an error arrives in
is longer: the same major, minor and opcode followed by **sixteen zero bytes**.
What those sixteen bytes are for is **not recovered**, but they are no longer
always zero and so the tail is a **field**, not padding. The experiment this
entry used to name — *provoke failures that plausibly carry detail and look for a
non-zero byte* — was answered in passing by §7.5: a **502 Get Account Class
naming a class id past the last class** comes back

```
00 01 00 0c 00 00 01 f6  00 00 56 41 00 00 01 bd  00 00 00 00 00 00 00 00
```

— `1/12`, opcode 502, then `00 00 56 41` and `00 00 01 bd`: ASCII **`VA`** and
**445**. That is the shape of the *(ID 4/116 @ TRN1071)* source tag the vendor's
own error dialogs show, so the tail plausibly carries *where in the server the
refusal was raised*. `GUESS`, on one example. *Experiment:* collect the tail from
a dozen different refusals in different subsystems and see whether the four-letter
group varies with the subsystem and the number with the site.

Measured against a stock `KDXServer.lexe` in a local container, twice in one
session and again in a fresh one:

```
600 Create Newsgroup, success   len=8    0000 0000 0000 0258
607 for a group that is absent  len=24   0001 000c 0000 025f  0000...0000  (16 zeros)
602 for a group that is absent  len=24   0001 000c 0000 025a  0000...0000
609 for a group that is absent  len=24   0001 000c 0000 0261  0000...0000
```

**Both implementations in this tree send eight bytes for an error as well as for
an ack**, and have done throughout, including in every run the vendor *client*
has been driven against — most recently a full round-5 regression in which that
client logged in, listed users, chatted, downloaded, and opened and saved *Edit
Newsgroup* against this tree's server without complaint
(`captures/rust5/EVIDENCE.txt`, the regression list; `S-10-edit-newsgroup.png`).
So a short type-1 is evidently accepted; the divergence is recorded rather than
repaired, because nothing has been measured that depends on the length and a
wire change needs a reason better than symmetry. What has *not* been shown is
that the client ignores the missing sixteen bytes in a case where it displays
the error — the regression above is a list of things that succeeded.
*Experiment:* provoke a refusal the client renders in a dialog (a 411 rename as
a non-admin) against a short type-1 and against a 24-byte one, and compare what
the dialog says.

The **code** also differs, and there the divergence is deliberate. This tree
answers `1/20` *Access Denied* for a newsgroup that does not exist as well as for
one the account may not read, where the vendor distinguishes them with `1/12`.
Copying the vendor here would build the enumeration oracle §6.6 exists to avoid:
a client that can tell "absent" from "forbidden" can map every group on the
server. See `rust/kdx-server/src/session.rs`, where the choice is made and said.

`OPEN` — **what the vendor answers a 602 on an absent group with is unsettled,
and this entry keeps the disagreement rather than resolving it.** Two runs
disagree and only one can be right about the general rule:

| run | account | 602 on an absent group | seen |
|---|---|---|---|
| the three rows above | the **owner** | `0001 000c` — 1/12, matching 607 and 609 | twice in one session, again in a fresh one |
| an earlier probe | a link that was **not** the owner's | `0001 0014` — 1/20 *Access Denied* | once |

Neither observation is being discarded, and no winner is picked here: the
condition that differs between them is **the account**, which is precisely the
unvaried condition the front matter's rule is about, and the honest reading is
that the minor code may depend on who is asking — which would make `1/12` mean
"no such group, *and you are entitled to know that*". Both readings survive the
evidence, so the entry stays `OPEN`. *Experiment that settles it:* the same
three requests (602, 607, 609, each naming a group id that does not exist) from
an ordinary account and from the owner, in one run, against one server, with the
two columns printed side by side; a `1/12` in both columns kills the
account-dependent reading outright.

That 423 returns **Access Denied** rather than a format complaint is worth
noting for §7.3: Set Volume Info is refused on permission grounds even to the
admin account, so the volume branch is gated, not merely unreachable.
Captures: `captures/acct-error-*.bin`, `captures/fa-error-*.bin`.

`CONFIRMED` — **1105 Set Folder Access** is the 0xb8 record plus **three**
strings: the name, the description, and an **identifying name** naming the item
to modify, whose length sits at **+0xb1** (the name length is at +0xad and the
description length at +0xaf, as in 1100). Padded to a 4-byte boundary. This is
the same shape as 511 Set Account, which appends an identifying login. Verified:
editing `UL`'s description takes effect and the privilege masks are preserved.

**1104 Folder Access Info** uses that same 0xb8 record — linked folder id at
+0x08, privilege masks from +0x0c, name/description lengths at +0xad/+0xaf and
the strings from +0xb8. (The 1107 *List* is the more compact per-item format
described above.)

`CONFIRMED` — **414 echoes the transfer reference too.** §8's reply rule was
confirmed for 413 and left open for the bulk sender that follows it, since 414
comes from a different builder (`0x80868b4`). Four downloads from the vendor's
own server, 29 bytes to 200 KB and byte-exact by md5, went through a client that
**refuses** a 414 whose `field0` is not the 412's reference — so the vendor's
bulk sender echoes it as the ordinary builder does.

`CONFIRMED` — **150 Disconnect User**: the target `u32be` user id at +0x00, the
message length at **+0x14** (then three pad bytes) and the message from
**+0x18**. A bare user id is too short, which is why the first probe was
silent. Verified two-client: the target receives **151 Disconnect Message**
carrying the text and the admin's name, and the server broadcasts *User
Departed*.

`CONFIRMED` — **the field in the zeroed area is a ban duration in seconds, and
it is not a flag.** Read from the server's own 150 handler (`0x0804c42c`) - no
sweep of the payload could have untangled it - and then tested against the real
server (`impl/ban_probe.py`, `captures/ban-probe.log`):

```
+0x00  u32be  target user id
+0x08  u32be  BAN SECONDS   0 = disconnect only; anything else bans the
                            target's address until now + n seconds, clamped
                            to 0x80000 (524288 s, a little over six days)
+0x11  u8     bit 0x01 suppresses the 151 to the target - it is cut off
              without being told why
+0x14  u8     message length     (+0x15..+0x17 pad)
+0x18         message bytes
```

Tested: a duration of 5 refuses the target's next login at +2 s and +3 s and
lets it in at +8 s, three runs out of three, while the same kick with a
duration of 0 lets it straight back in every time. **An expiry is the one
shape a connection teardown cannot imitate**, which is what makes this
different from the two false positives above - both of those rested on a
single failed reconnect a second after a kick. Five *milliseconds* could not
have blocked a login two seconds later, so the unit is the second.

The handler requires the payload to be at least `0x18 + message length` bytes,
byte-swaps the id at +0x00 and walks the session list for it, then byte-swaps
the `u32be` at +0x08. Zero takes the plain-disconnect path. Non-zero is
multiplied by 1000 and added to the current time to make an expiry in
milliseconds (§6.3's epoch), and the target's address string
- truncated at the `:` before the port, so a ban is **by IP address, not by
account** - is recorded against it. The disconnect message the target receives
gets `"\nBanned by <name> (<...>)."` appended, which is the string constant
that identifies the branch.

`CONFIRMED` — **a ban does not apply to `127.0.0.1`, and the exemption is
hard-coded.** The matcher that decides whether a connecting address is banned
strips the port, and *before consulting the list at all* compares a 9-character
host against the literal string `"127.0.0.1"`; on a match it returns "not
banned" and never walks the list. Anyone testing a ban over loopback therefore
sees the feature do nothing - which is exactly what the first three runs of
`impl/ban_probe.py` reported, over 127.0.0.1, with every control passing. The
same probe over the host's own address bans on the first try. A reimplemented
server should keep the exemption: it is what stops an operator locking
themselves out of their own machine.

`OPEN` — **which bit is Can Ban Users, if any.** The handler tests four bits in
the actor's session record. Those offsets land on the account bitmap of §7.5
with **byte 0 at +0x44**, and three independent agreements fix that base rather
than assuming it:

| Handler test | Byte, bit | Already known to be |
|---|---|---|
| `actor+0x49 & 0x40` gates the whole request | 5, `0x40` | Can Disconnect Users |
| `target+0x49 & 0x20` blocks it | 5, `0x20` | Cannot Be Disconnected |
| `actor+0x44 & 0x80` overrides that block | 0, `0x80` | Protected Account |

All three were established behaviourally *before* the handler was read, and all
three fall out of the same base. The third row also explains an observation
that previously had none: the built-in owner can kick a *Cannot Be
Disconnected* account and an ordinary administrator cannot, because the owner's
account carries Protected Account.

The fourth test, `actor+0x49 & 0x10` - byte 5 bit `0x10` - sits immediately
before the ban branch and looks like the privilege. **It is not one.** Both
sides of that test reach the same code: when the bit is absent the handler
makes one extra call and jumps straight back into the ban path. Checked rather
than inferred, because reading a jump target is easy to get wrong: an account
given *every* bit except `0x10` bans anyway (`impl/ban_probe.py` phase 3). So
on this build banning is gated only by *Can Disconnect Users*, and the editor's
**Can Ban Users** box - whichever bit it sets - does not stop anyone. That is
a hole in the vendor server, not a privilege; a reimplementation should gate
the duration on its own bit rather than copy this.

This also explains the sweeps that found nothing. Setting the payload **byte**
at +0x08 to 1 makes the `u32be` 0x01000000, which clamps to the maximum and
bans for six days - the sweep did hit the right field. Every one of those runs
was over loopback, where the exemption above discards the ban unread.

`SUPERSEDED` by the negative confirmation below — 422 is a message the server
*sends*, not one it answers. Recorded as it stood: **422 Volume Info** is
dispatched but silent on an empty payload, a path, and a base id. **The original
client never sends it** in anything we have
been able to make it do. Ruled out by driving the real client and reading the
wire (`captures/volume-cli.log`):

- **Get Info on a base folder** — the obvious candidate, since a base folder is
  the nearest thing KDX has to a volume. It sends **409**, exactly as Get Info
  on an ordinary file does, and the Folder Info window it opens has no capacity
  or free-space field at all.
- The **Location** popup in that window, and the **path** popup in the File
  Browser toolbar: both are local, no traffic.
- The **server node's context menu** in the folder tree: that is the server
  command menu (Accounts, Folder Access, Server Settings…), with no volume
  entry.
- **Uploading**: 415/416/417 only, with no free-space check
  (`captures/up4-cli.log`).

So whatever reaches 422 is not in the file-browsing UI. Two possibilities left:
a server configured with more than one base *volume* rather than more than one
base folder, or a client build newer than the 1.620 pair we hold.

**Ours, not the vendor's.** The two rules below are *implementation policy* in
our server. They are not protocol: nothing of the sort was observed of the
vendor, none of it shows on the wire, and no client can tell they exist except
by being refused a connection.

- Live sessions are bounded **per source address** and **per account**.
- The **guest class is exempt from the per-account bound**, because a shared
  unauthenticated account is one name for everybody — bounding guest per account
  would cap the whole server at one guest.

The vendor's nearest equivalent is the automatic `4/119` flooding ban above, and
it is a different mechanism: a ban by address on connection *rate*, not a cap on
concurrent sessions.

#### Flood policy — ours, not the vendor's

Also *implementation policy*. The only part of it a client can observe is the
error code, and the code is the vendor's: `4/119`. The **shape** of the limit,
the numbers in it and which opcodes it covers are ours, derived from what each
request costs this server and not measured from a stock one.

Two independent token buckets per connection. Neither is a ban; we do not
actually ban, and a refused request may simply be sent again later.

| Bucket | Opcodes | Denominated in | Burst | Refill |
|---|---|---|---|---|
| conversation | 207 Send Chat Text, 300 Send Private Message | bytes fanned out | 1 MiB | 256 KiB/s |
| work | 100, 400, 507, 508, 511, 512, 600, 601, 604, 611, 612 | requests | 24 | 6/s |

A fan-out is charged `recipients x max(payload, 512)` — the payload times the
number of people who will actually receive it, with a floor per delivery
because a §3 frame costs a header, block padding, an AES pass and a `write`
however short it is. A request whose charge exceeds the whole burst is admitted
when the bucket is full and the charge then taken in full, so a legitimate
full-size line into a large room goes out late rather than never.

Three properties are asserted by `rust/kdx-server/src/chatflow.rs` and are the
whole of what this policy promises:

1. **Every 207 is answered.** `0/0` means the line is being delivered to every
   member of the room; `4/119` means it was refused by the conversation bucket;
   `1/20` means the sender may not speak there. There is no fourth outcome and
   no silent discard.
2. **An accepted line reaches every member of the room.** The audience is
   resolved once, charged for, and then written to.
3. **The two buckets are independent.** Browsing a share, reading the account
   list or posting news cannot make a person unable to speak.

*Why two buckets and not one.* One bucket over both is what this server shipped
first, and it had 220 of 250 chat lines paced 3 ms apart refused, while a client
that had just opened the File Browser was told it was banned for flooding for
the first line it typed. A bucket that counts requests charges a 34-byte line
into a two-person room the same as a 64 KiB line into a 256-user room — half a
million times the work — so a single rate cannot be right for both, and the one
chosen was right for the second. The evidence, before and after, is in
`captures/rust10/chat-relay-EVIDENCE.txt`.

*Note on the code.* `4/119` reads *Banned for flooding* and no ban is imposed.
It is used anyway because it is the code the vendor's own server sends for this
condition and the code a vendor client is built to understand; a client that
showed "you may not do that" for a refusal that clears in a second would be
worse. A client of ours should say *the server is asking you to slow down*.

### 7.11 Remaining chat and file operations

`CONFIRMED` — verified live:

| Request | Payload | Notes |
|---|---|---|
| 201 Delete Chat | `u32be` chat id | permanent chats only; deleting the stock Public Chat is refused |
| 220 Set Chat | the 219 Chat Info record, echoed back | fetch-modify-send, like 504 |
| 421 Empty Trash | empty | |

The **fetch-modify-send** idiom recurs across the admin surface: 504 Set Account
Class, 220 Set Chat and (per §7.5) 511 Set Account all take the record their
corresponding *Get* returns. Where a `Set` refuses a hand-built record, echoing
the `Get` reply is the reliable route.

`CONFIRMED` (negative) — **801 Close Process Monitor is not implemented**: it has
no dispatch reference in the server (the same test that cleared 404/406 and the
tracker opcodes) and is silent on the wire. 800 Open and 804 Terminate are real;
801 is a catalog name only.

`RESOLVED` — the three entries below were grouped as "still unresolved"; all
three now have answers, two of them negative. Kept as a group because the
reasoning that separated them is worth reading.

All three below are now resolved. The last of them, **222/223 Get Chat DCC
Addresses**, was recovered on 2026-08-27 and is written up in §9.1; the bullet
here is kept for the record of how it was mis-read.

- ~~420 Launch File~~ — `CONFIRMED`: an 8-byte zero header then the **full item
  path** (§7.3); my earlier probe wrongly used the parent+names shape. This is
  **remote execution on the server host** — the client shows an explicit warning
  before sending, greys the command out for non-executables, and it needs the
  launch privilege. The server accepts the request (kind-0 reply); whether the
  process actually spawns was not verified in the headless container.

  Both clients build it (`impl/kdx/messages.py::build_launch_file`,
  `kdx-net`'s `files::build_launch_file`) behind a warning dialog, and **both
  servers refuse every 420 they are sent**, deliberately and with the same
  `1/20` an unprivileged account would get: a server that executes what a
  client names is a remote shell with extra steps. Neither implementation greys
  the command out for non-executables — §6.3 gives a listing a kind word, a
  subtype and a derived type tag, and none of the three is a confirmed "this is
  executable" for a server whose operating system the client is never told.
  A folder is refused; everything past that is the launch privilege.
- **422 Volume Info** — silent on empty, a path, and a base id.
- ~~222 Get Chat DCC Addresses~~ — `CONFIRMED`, and the "error `0x14`" reading
  was wrong: that was a **non-voice** chat being asked. A **voice** chat answers
  a 222 with a 223 of the other members' DCC endpoints. The request is a bare
  `u32be` chat id; the errors are `1/2` (empty), `1/12` (no such chat) and
  `1/20` (a chat that exists but is not a voice chat — the gate is the flag, not
  membership). Full layout and both-ends verification in **§9.1**.
- ~~422 Volume Info~~ — `CONFIRMED` (negative): **it is not a request at all.**
  Scanning the server binary, 422 appears only as a *pushed argument* (at
  `0x0804f60a`, inside the Get File/Folder Info code path, and again at
  `0x0809c607`) and **never in a `cmp`**, i.e. the server only ever *sends* it and
  never dispatches it as an incoming message. That is why every probe was silent,
  and it matches the catalog name lacking a `Get` prefix. A client implementation
  needs only to **parse** 422 if it arrives — the server substitutes it for a 410
  File/Folder Info reply when the target is a volume rather than a file or folder.
  The stock single-base test server never takes that branch, so the exact trigger
  is unexercised here.

## 8. Direct Client Connection (DCC)

`CONFIRMED` — KDX clients can connect **directly to each other**, with no server
involved; Haxial's own description is that clients "can connect to each other
directly to communicate without requiring the use of a server". DCC is also the
transport that **voice** rides on (§9).

**Listening.** A client listens for DCC on **TCP 10600** by default. The setting
is *Settings → More Settings → "Enable DCC On Port"*, and it is **ticked by
default** — a freshly installed client is DCC-reachable. (Confirmed from
`/proc/net/tcp` in the container: the client binds `0x2968` = 10600 once it is
past its licence dialog.)

**Connecting.** The client's Connect window has a **Type** selector offering
*Auto-Detect, Server, Client/DCC, Tracker, GConsole*; choosing **Client/DCC**
makes it dial another client.

### 8.1 The DCC handshake

The DCC handshake is the §4 handshake with two differences:

1. **The opener is 36 bytes and carries no login field**, so its version is
   `0x01100000` (zero low nibble — see §4.1a, where the version's low nibble
   encodes the login-field size). Layout is otherwise identical: `%TXP`/`%KDX`
   magics, `field20`, and three session words at +0x18.
2. **The link is keyed with the guest master key** — the key an *empty* password
   derives (§4.4). DCC has no account and no password, so both ends already know
   the key.

`CONFIRMED` by two independent experiments:

- **As responder:** answering a real client's DCC opener with a challenge, its
  token's `E_k` matched `master_key("")` exactly, and its story slice verified
  against the position we chose.
- **As initiator:** `Client.connect_dcc()` dials a real client on 10600, completes
  the handshake and exchanges application messages — the peer answers
  `Set Identity` with its own identity and sends `SKPK`.

After the handshake the connection carries ordinary §3 frames, so the whole
message layer works over DCC exactly as it does to a server.

`CONFIRMED` — **the responder side is implemented and works between two
clean-room clients.** `kdx/dcc.py` answers a DCC opener with a challenge,
verifies the caller's token and story slice against the guest key, and accepts;
the caller then sends its SKPK and receives ours. A second connection arriving
at the same port with a 44-byte opener at version `0x01100005` is a voice link
and is keyed with **our** SKPK rather than the guest key, which is how the two
are told apart. `impl/tests/test_dcc_voice.py` places a whole call this way —
DCC link, SKPK exchange, 1000/1001/1002, then 1003 frames — with no server
involved, and 440 Hz fed in comes back out at 440 Hz with a peak error of 457
in 12000 after each frame's onset, which is ordinary 4-bit ADPCM loss.

This does not supersede §8.2: a *real* client still refuses our responder. What
it settles is that the responder logic itself is right, since our own initiator
— which a real client accepts — completes it.

`CONFIRMED` — **the original client logs into our clean-room server.** The last
obstacle was the accept's story slice: it must be taken at the position the
client demanded in its opener at +0x14 (§4.1a), not at one the server picks. Our
server chose randomly, and the client hung up on the accept every time with
*"Received data that was invalid according to the protocol (ID 4/116 @
TRN1071)"*.

Finding it needed a **differential harness** (`tools/mitm/`): the original client
and the original server either side of a proxy that swaps exactly one message
for ours. Both links share a key that depends only on the password, so a single
message can be substituted and the rest relayed verbatim. That narrowed the
fault to twenty bytes — our accept was byte-identical to the real server's in
`[0:16]`, `[16:20]`, `[40]` and the padding, and differed only in `[20:40]` —
after which the rule fell out of the captures.

Read the verdict **off the wire**, not off the screen: a satisfied client sends
576 bytes of application traffic within milliseconds of the accept, a refusing
one sends none and closes. An earlier harness counted error dialogs on the
virtual display, silently inverted once a stale dialog outlived a run, and sent
this investigation after the wrong field for a day. Findings from it were
withdrawn; two are worth keeping as negatives, since both looked compelling: the
**challenge's** story position may be set to anything, and the `03 a2` tag in
nonce word 0 is **not checked** despite appearing in every capture.

Verified end to end: the original 1.620 client completes the handshake against
`impl/kdxsrv`, logs in as an ordinary account, lists the server in its Chat List
and opens its User List, and the session stays up.
`impl/tests/test_accept_position.py` pins the rule against captured bytes and
against our own server's accept.

`CONFIRMED` — **a reply echoes its request's frame reference, and sets the
header counter to 1.** The frame's `field0` is a request/response tag, not a
sequence number: a real server answers a 400 whose `field0` is `0x30951825`
with a 401 carrying `0x30951825`, and its header counter is **1** where an
unsolicited push leaves it **0**. Uniform across 401, 503, 506, 513 and 606.

Both halves matter, and neither is optional. A clean-room server that returned
a byte-perfect 401 with its own reference - or with the right reference and a
zero counter - left the original client's File Browser sitting on *"Waiting for
list…"* forever, with the correct listing already delivered and decrypted. Our
own client never noticed, because it reads replies in order and ignores the
tag; only the original client is strict. Pushes (user lists, chat, broadcasts)
keep their own reference and counter 0.

`CONFIRMED` — **the rule is not universal: at least one type is push-only.**
107 Server Greeting is consumed by the vendor client *only* as a push. Answering
a 112 Get Server Greeting with a reply-framed 107 — the request's `field0`
echoed, counter 1, exactly as the rule above prescribes — produces no error and
no window; the client silently ignores it. Answering the same 112 with a
push-framed 107 — our own frame reference, counter 0 — opens the greeting window
with the full text. The payload bytes were identical in both runs; only the
framing changed.

The **vendor server frames it the same way**: a bare 112 put to a stock
`KDXServer.lexe` comes back as a single push-framed 107 and nothing else — no
reply framing, and no type-1 ack either (§7.10, where an earlier claim of an
accompanying `0/0` is corrected). So this is not a client quirk that a server has
to work around; it is what the protocol's own server does, observed from both
ends.

So the rule above is the **default**, not a law. A type the client only ever
expects unsolicited is answered by pushing it, request or no request, and it
fails silently when it is not — which is the worst way for a framing rule to
fail, since the visible symptom is a feature that does nothing. 112/107 is the
one such pair observed (§7.10); whether others exist is `OPEN`.

`CONFIRMED` — the accept token signs the **initiator's opener nonces** (verified
offline against a real login capture: the server's token `E_k` matches
`SHA1(master ⋈ client-opener nonces)`, not its own challenge nonces).

`CONFIRMED` — **the accept is a complete proof, on every kind of link, and the
story slice sits at the position the caller demanded in its own opener.** §8.2
records both halves for a DCC *peer*; they were untested for a server, which is
why a client could get away with reading byte 40 and nothing else. Measured
2026-08-26 on a native x86-64 Linux host, with the vendor binaries running
directly rather than under emulation — for each link, the accept's `[0..20]`
was compared against `E_k(SHA1(master ⋈ our opener nonces))` and its `[20..40]`
against `story[pos .. pos+20]`, with `pos` taken from **our opener's `field20`
at +0x14**:

| Link | our `field20` | `E_k` digest | digest tail `[16:20]` | story slice |
|---|---|---|---|---|
| `KDXServer.lexe` login | `0x205` = 517 | match | match | match |
| its §7.4 transfer link | `0x332` = 818 | match | match | match |
| `KDXTrackerServ.lexe` | `0x205` = 517 | match | match | match |

The slice at 517 begins `rupted. "My buzzer's` and the one at 818
`med his fist down on`, which are the blob's own words at those offsets.

Two things follow. **A client can and should verify the accept** — before this
was measured, a peer holding no key at all could complete a handshake and fail
only on the first application frame. And **the position is the opener's, not
the challenge's**: the transfer row is the proof, since that server chose its
own position for the challenge while its accept quoted 818.

## 9. Voice (reconnaissance)

Voice rides on **DCC** (§8), not on the server connection: the manual is explicit
that you "first connect to someone using DCC… then Commands → the person → Voice
Chat", and a conference call is a **full mesh** of DCC links ("in order for
everyone in the conversation to hear everyone else, they must connect to everyone
else"). A chat room flagged *Voice Chat* just automates the mesh — joining it
makes the client DCC-connect to everyone else in the room. The server's only role
is handing out peers' DCC addresses via **222/223**.

`CONFIRMED` — voice is handled **in the client binary**, as peer-to-peer implies:
`KDXClient.lexe` references 1000 thirty-one times while `KDXServer.lexe` has no
voice dispatch. Handlers (client): **1000 Start Voice → `0x8094074`**,
**1002 Set Voice Format → `0x80943a0`**, **1003 Voice Data → `0x809455c`**,
dispatched from `0x0808f290`.

`CONFIRMED` — there is a **voice state machine** on the connection object, a byte
at **`conn+0x1bd`**: Start Voice checks for state **2**, and Voice Data requires
state **3** (plus a flag at `conn+0x22a`). Set Voice Format requires a payload of
at least **24 bytes** (`cmp dword [ebp+0x18], 0x17`).

`SUPERSEDED` (see §9.2, §9.3 — the formats were recovered from a two-client
capture, and the codec is implemented in `impl/kdx/adpcm.py`). Kept because the
reasoning below explains why the first attempts saw nothing.

`OPEN at the time` — **the message formats are not recovered, and this
environment cannot validate them.** Sending 1000/1002 over a live DCC link (which is otherwise fully
working) produces no reply, and the reason is environmental rather than
protocolar: the container has no audio hardware, the Linux client links **no audio
library at all** (only libstdc++, libX11, libm, libc, libgcc — no ALSA, and no OSS
device paths in the binary), and the client's own *Voice Settings* panel reports
**"(no devices)"** for both input and output, greyed out. A client that cannot
open an audio device appears never to enter voice state 2.

Recovering voice therefore needs either an environment where the client has a
working audio device, or a static reconstruction of the three message formats
from `KDXClient.lexe` followed by replay against a peer that will accept them.

### 8.2 The responder side (partially recovered)

Captured by having the clean-room client dial a real client and logging what the
real peer sends back (`impl/dcc_peek.py`):

`CONFIRMED` — the **DCC challenge uses version `0x01100000`**, not the
`0x01200000` a *server* sends. Its `field20` at +0x14 carries the story position
in its low 16 bits, so the position read as a `u16be` at +0x16 and the `u32be` at
+0x14 are the same number.

`CONFIRMED` — the responder's **accept token signs the initiator's opener
nonces** (checked directly: `E_k` equals `SHA1(guest key ⋈ our opener nonces)`).

`CONFIRMED` — the accept's 20-byte story slice is taken at the position the
**caller demanded in its opener** at +0x14, which is unrelated to the one in the
challenge. The observation that first showed this was here and was misread at
the time: the challenge said 1478 and the accept's slice sat at **517**, which
looked arbitrary but is `0x205` — the constant field20 our own client sends. It
was answering us.

`CONFIRMED` — **the accept must be a proof, and ours was empty.** Building a
server (§10) showed that a real server's accept signs the *caller's* opener
nonces and carries its own story slice; our DCC responder sent 44 bytes with
nothing in them but subtype `0x10`. Our own client only checks that byte, so
peers of ours accepted each other and the fault stayed hidden. `kdx/dcc.py` now
sends a real proof. Whether that alone satisfies a real client is untested —
the server's identical accept is still refused (§10), so at least one further
condition remains.

`CONFIRMED` — **a real client accepts our DCC responder.** The missing piece was
the same one that gated the server (§10): the accept's story slice must sit at
the position the **caller** demanded in its opener at +0x14, not at one the
responder picks. `kdx.dcc.answer_handshake` now answers there, and a real 1.620
client dialled at *Connect → Type: Client/DCC* completes the handshake and sends
640 bytes of application traffic straight after the accept. Its own Connecting
window says it outright: **"Logged in. Waiting for info…"**.

`CONFIRMED` — **the full responder works.** `kdx.dcc.DCCServer` — the listener
the GUI uses — completes the link and sends the SKPK and Set Identity a real
peer sends afterwards; the client then establishes the DCC connection rather
than sitting at "Waiting for info…". A bare responder that answers the
handshake and says nothing more leaves it waiting, which is what the first test
showed.

Note there are **two** responder paths in `kdx/dcc.py` — `answer_handshake` and
the listener's own — and both build an accept. Fixing one and testing through
the other is how the demanded-position rule appeared to still be broken after it
had been found; both now answer at the caller's position.

`CONFIRMED` — **the client version a peer compares lives in the SKPK (117), as a
`u16be` at +0x28.** KDX writes it the way it writes the server's: `0x0654` =
1620 = 1.620, the last release. Ours said `0x0640` (1.600), so a real client
greeted our responder with *"The other person is running an older version of KDX
Client. Some functions may not work."* — the link worked regardless; the warning
was the only symptom. Advertising `0x0654` removes it, verified against a real
client. `kdx.dcc.CLIENT_VERSION`.

The session confirms the rule holds for DCC and not just for a server login: the
caller's opener asked for position `0xf4`, and answering *there* is what it
accepted. Reading this off one protocol layer and finding it true on the other is
the strongest evidence yet that the demanded-position handshake is one mechanism,
not two coincidences.

Outbound DCC in this build is reached through **Connect… → Type**, whose choices
are Auto-Detect, Server, **Client/DCC**, Tracker and GConsole. It is *not* in the
user-list context menu (Send Message, Get Info, Copy Description, Ignore,
Disconnect), which is where this was looked for and not found for some time.

### 9.1 Get Chat DCC Addresses — recovered (222 / 223)

`CONFIRMED` — **222 is a server request after all, and it is answered for a
voice chat.** §8 long recorded it as *"returns error `0x14`, DCC is
peer-to-peer, exercising it needs two clients"*. That was a non-voice chat being
asked. Driven against a stock 1.620 server with three logins in the stock
*Voice Chat* (`captures/rust-dcc222/EVIDENCE.txt`,
`rust/kdx-net/examples/chat_dcc.rs`):

**Request (222).** A bare `u32be` chat id, nothing else. The error surface,
each type-1 body echoing the failing opcode `0xde` = 222 at `+0x04`:

| payload | reply |
|---|---|
| empty | `1/2` |
| a chat that is not a voice chat (e.g. Public Chat) | `1/20` |
| a chat id that does not exist | `1/12` |
| a voice chat | **223** |

The gate is the **voice flag**, not membership — the asker got `1/20` for the
non-voice Public Chat whether or not it had joined it. The three refusals are
distinct here, unlike the join path (§6.4) which folds them to one `1/20`;
keeping them apart leaks nothing, because a voice chat is in the 215 list
already.

**Reply (223).** Concatenated records, **no count header**, delimited by the
payload length, one per **other** member (the asker is excluded):

```
+0x00  u32be  member user id
+0x04  8      ?? zero
+0x0c  u16be  ?? zero
+0x0e  u8     length of the address string
+0x0f  u8     length of a second string, always 0
+0x10         "host:port", then the second string
```

padded to a 4-byte boundary; the stride is `round4(0x10 + addr_len + str2_len)`.
The address is the **source IP of that member's control connection plus the DCC
port it advertised in its 100** — precisely the endpoint to dial for the mesh.
The pad byte is **not zero** (`cc`, `00` and `ff` across three runs): it is
uninitialised server memory, the §6.3 trait, so a reader keys off the length
fields.

`CONFIRMED` (both ends) — our own `kdxd` answers 222 with the same three error
codes and a 223 that is byte-for-byte the vendor's **except the two pad slots**,
which a clean-room server writes as zero rather than leaking heap.
`kdx-net::messages::{build_get_chat_dcc, parse_chat_dcc}` are the codec and
`kdx-net`'s `voice_call` tests pin it against the vendor bytes. What is not yet
built is the client wiring — a room-menu *Voice Chat* that sends 222, parses the
223 and dials each peer; the Voice Controls **Dial** box already reaches one
peer by address.

### 9.1a Voice over DCC — how far the live path gets

With the Wine + virtual-audio platform (`docker/README-voice.md`) the trigger path
works end to end up to the point of negotiation:

1. A clean-room peer dials the Windows client's DCC port and holds the link
   (`impl/dcc_hold.py`).
2. The peer appears **by name in the client's Commands menu**, with a submenu
   offering *Send Message… / Voice Chat / Get Info / Disconnect*.
3. Clicking **Voice Chat** opens the client's **Voice Controls** window — so the
   client does try to start a voice session with our peer.

`CONFIRMED` — at that point the client raises **"An unknown error has occurred
(protocol breach). (ID 1/3)"** and **sends nothing**. Raw socket logging shows the
only traffic from the client is its opening SKPK and Set Identity; no 1000 Start
Voice is ever emitted. So the breach is a local precondition check, not a reply
we mishandled.

`CONFIRMED` — **SKPK (117)** is part of the DCC opening exchange, 48 bytes, and
carries recognisable material: fragments of `SHA1("")` (the guest key the link is
keyed with), the sender's **DCC port** as a `u16be` at +0x22 (observed `0x2968` =
10600), a `1` at +0x24 and `0x0640` at +0x28 (version 1600). Its name suggests a
session/public key exchange.

`SUPERSEDED` (see §9.3 — the precondition is that the **peer's Voice Controls
window is open**; the client says so in as many words when it refuses).

`OPEN at the time` — the precondition for voice is not yet met. Sending a
structurally similar SKPK back does **not** satisfy it. The likeliest candidates are that SKPK
carries a real key the peer must answer correctly, or that Set Identity must
advertise a voice capability our server-shaped identity omits. Recovering voice
needs that precondition identified — most cheaply by diffing what two *real*
clients exchange before voice against what our peer sends.

### 9.2 Voice negotiation — recovered

Captured between **two real Windows clients** under Wine, with loopback packet
capture (`docker/wine-two.sh`, decoded by `impl/pcap_dcc.py`). Client A dials
client B over DCC, then *Commands → B → Voice Chat*.

`CONFIRMED` — **voice runs on its own TCP connection**, opened to the peer's DCC
port, exactly as file transfers open a second connection to the server (§7.4).
The DCC control link stays up alongside it.

**The voice connection's handshake** differs from the DCC control handshake:

| | control DCC (§8.1) | voice connection |
|---|---|---|
| opener | 36 bytes, version `0x01100000` | **44 bytes, version `0x01100005`**, field20 `0x00000201` |
| challenge | version `0x01100000` | version `0x01100000`, field20 varies |

`CONFIRMED` — **the voice link is keyed by the *peer's* SKPK.** Both sides send
a 117 SKPK on the DCC control link; the voice connection decrypts under the one
sent by the side being dialled, not the initiator's. Frames start at offset 88
of the stream — a 44-byte opener followed by a 44-byte token. (Decoding the
capture with the initiator's SKPK yields nothing, which is what made an earlier
extraction attempt look like a dead end.) `impl/voice_extract.py` recovers the
frames from a pcap.

`CONFIRMED` — **the voice link is keyed by SKPK, not the guest key.** The 48-byte
SKPK (117) exchanged on the DCC control connection carries a **32-byte master key**
in its first 32 bytes, and the voice connection's frames decrypt under it exactly.
Structurally it is the guest key with four of its eight words replaced by
per-session random values — words 1, 3, 4 and 7 match `master_key("")` while
words 0, 2, 5 and 6 are fresh each session. The remainder of SKPK carries the
sender's DCC port (`u16be` at +0x22, e.g. `0x2968` = 10600), a `1` at +0x24 and
`0x0640` (version 1600) at +0x28.

This mirrors the file-transfer design (§7.4): a second connection whose key is
handed over in-band on the already-encrypted primary link.

**The negotiation itself:**

```
initiator -> peer :  1000 Start Voice        (empty payload)
peer -> initiator :  1001 Start Voice (R)    payload 00 64 00 07
```

The 4-byte reply reads as two `u16be` fields, `0x0064` (100) and `0x0007` (7) —
`LIKELY` a volume/percentage and a format or codec selector, which would fit
1002 Set Voice Format being the follow-up that changes them. No 1003 Voice Data
followed, because neither client had a real microphone: PulseAudio's virtual
source produces silence, and the clients transmit only when there is input (the
*Transmit Only When Key Is Down* option implies a gate).

### 9.3 Voice format and data — recovered

Captured with a 440 Hz tone fed into the virtual microphone (PulseAudio
`module-null-sink` + `module-virtual-source`, so the clients see a mic that is
actually producing signal), both Voice Controls windows open, and *Start
Microphone* pressed on the initiator.

`CONFIRMED` — **the remote peer must have its Voice Controls window open**, or the
initiator refuses with *"The remote user does not have his/her Voice Controls
window open."* This is the precondition that made every earlier attempt fail: our
clean-room peer had no such window, so the client aborted with a protocol breach
before sending anything.

**1002 Set Voice Format** — 24 bytes, sent by the initiator right after 1000:

```
+0x0e  u16be   sample rate in Hz      (0x2b11 = 11025)
+0x10  4 bytes codec FourCC           ("ADPC" — ADPCM)
+0x14  u16be   latency in ms          (0x01f4 = 500)
+0x16  2 bytes 01 10
```

Every field matches what the client's Voice Controls window displays
(*Rate: 11025 Hz (5.3KB/sec)*, *Latency: 500 ms*), which is a good independent
check on the decode.

**1003 Voice Data** — a steady stream of frames with a **2760-byte payload**, one
per latency period, and the payload is **pure 4-bit ADPCM with no header**: 2760
bytes = **5520 samples**, which at 11025 Hz is 500.7 ms — the latency 1002
announced. (5520 is 11025/2 rounded up to a multiple of 16.)

`CONFIRMED` — **the codec is standard 4-bit IMA/DVI ADPCM, packed high nibble
first.** Decoded with the stock IMA step and index tables and a zeroed predictor
per frame, the captured frames reproduce the 440 Hz tone that was fed into the
virtual microphone: 440–458 Hz by zero-crossing rate across the capture, with
96–98 % of the spectral energy in the 440 Hz bin.

The nibble order needed a careful test. On loud frames **both** orders decode to
~440 Hz — the fundamental survives a mis-ordered decode — and both show a 440 Hz
spectral peak, so neither a spectrum nor a mid-capture frame decides it. The
**onset** frames do: there, high-first gives 439–456 Hz while low-first lands
between 26 and 375 Hz. `impl/kdx/adpcm.py` implements it, and
`impl/tests/test_adpcm.py` runs on the onset frames precisely so the wrong order
fails; the test asserts that low-first does *not* pass, so it cannot silently
stop discriminating.

Re-encoding decoded audio reproduces it exactly and yields the same 2760-byte
frame size, as IMA requires.

`CONFIRMED` — **the ADPCM state resets at every frame.** An earlier reading of
these bytes as a 4-byte header was wrong; the giveaway is statistical. Across 54
captured frames the first four bytes are **95% nibbles `7` and `f`** — the two
maximum-magnitude step codes — while the rest of the frame spreads evenly over
the low nibbles. That is exactly the signature of a decoder starting from a
zeroed predictor and taking maximum steps to catch up with the signal. Frames are
therefore independently decodable, which is the sensible design for a real-time
stream that tolerates loss.

`CONFIRMED` — **the 1001 Start Voice (R) payload is a result, not settings.** It
is four bytes read as two `u16be` fields:

| observed | peer state | meaning |
|---|---|---|
| `00 00 00 00` | peer's Voice Controls window **open** | accepted |
| `00 64 00 07` | peer's Voice Controls window **closed** | refused |

An earlier draft read `00 64 00 07` as `100` = the *Sensitivity* field shown in
Voice Controls (which does default to 100) and `7` as a rate selector. That was a
coincidence: setting the peer's Sensitivity to **50** and repeating the capture
produced `00 00 00 00`, not `00 32 …`. The variable that actually changed the
payload was whether the peer had its Voice Controls window open — the same
condition behind the *"The remote user does not have his/her Voice Controls
window open"* refusal.

**The complete voice sequence**, all over the dedicated voice connection (§9.2):

```
initiator -> peer :  1000 Start Voice        (empty)
peer -> initiator :  1001 Start Voice (R)    00 64 00 07
initiator -> peer :  1002 Set Voice Format   rate / "ADPC" / latency
initiator -> peer :  1003 Voice Data         2760-byte ADPCM frames, repeating
```
